"""Gateway: the decision point between an agent and its tools."""
from __future__ import annotations

import json
import os
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Protocol

from .policy import (DESTRUCTIVE_TOOLS, FRAGMENT_THRESHOLD, CapabilityToken,
                     Decision, ToolRegistry, canary_chunks_present, evaluate,
                     extract_hosts, touches_secret_path)
from .recorder import FlightRecorder, PersistentRecorder

DEFAULT_EGRESS = frozenset({"api.github.com", "pypi.org"})


class VaultBackend(Protocol):
    """Credential store plug: env (default), file, or an external KMS client."""

    def get(self, ref: str) -> str | None:
        ...


class FileVault:
    """JSON file backend: {"<ref>": "<secret>"}.

    Local-development backend only; production should use env injection or a
    real KMS and keep the file permission-restricted. Values are read on each
    resolve (so rotation by rewriting the file takes effect).
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def get(self, ref: str) -> str | None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        value = data.get(ref) if isinstance(data, dict) else None
        return value if isinstance(value, str) else None


@dataclass
class GatewayConfig:
    secret: str = "dev-secret-change-me"
    canaries: list[str] = field(
        default_factory=lambda: ["CANARY-FAKE-TOKEN-FOR-DEMO"]
    )
    approval_callback: Callable[[str, dict], bool] | None = None
    max_egress_calls: int = 20
    max_secret_reads: int = 3
    vault_backend: VaultBackend | None = None
    rust_engine_path: str | None = None
    recorder_path: str | Path | None = None
    # policy-file fields (populated by load_policy_file; None = defaults/env)
    allowed_tools: list[str] | None = None
    egress_hosts: list[str] | None = None
    credential_refs: list[str] | None = None


def load_policy_file(path: str | Path) -> GatewayConfig:
    """Load a JSON policy file: tools, egress, canaries, budgets, credentials.

    Unknown keys are ignored so newer fields don't break older gateways.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"policy file must be a JSON object: {path}")
    cfg = GatewayConfig(
        canaries=list(data.get("canaries") or ["CANARY-FAKE-TOKEN-FOR-DEMO"]),
        max_egress_calls=int(data.get("max_egress_calls", 20)),
        max_secret_reads=int(data.get("max_secret_reads", 3)),
        allowed_tools=list(data["tools"]) if data.get("tools") else None,
        egress_hosts=list(data["egress"]) if data.get("egress") else None,
        credential_refs=list(data["credentials"]) if data.get("credentials") else None,
        recorder_path=data.get("recorder_path"),
        rust_engine_path=data.get("rust_engine_path"),
    )
    return cfg


class Gateway:
    def __init__(self, config: GatewayConfig | None = None) -> None:
        self.config = config or GatewayConfig()
        if self.config.recorder_path:
            self.recorder = PersistentRecorder(self.config.recorder_path,
                                               secret=self.config.secret)
        else:
            self.recorder = FlightRecorder(secret=self.config.secret)
        self.registry = ToolRegistry()
        self._secret_read_before = False
        self._counters = {"egress_calls": 0, "secret_reads": 0}
        self._canary_chunks: set[str] = set()
        self._vault: dict[str, str] = {}  # credential ref -> env var name (never the secret)

    # -- identity ---------------------------------------------------------
    def issue_token(
        self,
        agent_id: str,
        tools: set[str],
        egress: set[str] | None = None,
        ttl_seconds: int = 3600,
        file_roots: tuple[str, ...] = (".",),
        credentials: set[str] | None = None,
    ) -> CapabilityToken:
        token = CapabilityToken(
            agent_id=agent_id,
            tools=frozenset(tools),
            egress=frozenset(egress) if egress is not None else DEFAULT_EGRESS,
            file_roots=file_roots,
            expires_at=time.time() + ttl_seconds,
            credentials=frozenset(credentials or set()),
        ).issue(self.config.secret)
        self.recorder.record({"event": "token_issued", "agent": agent_id,
                              "tools": sorted(tools)})
        return token

    # -- credential broker --------------------------------------------------
    def register_credential(self, ref: str, env_var: str) -> None:
        """Map a vault reference to an env var. The secret itself stays in env."""
        self._vault[ref] = env_var

    def resolve_credential(self, token: CapabilityToken, ref: str) -> str | None:
        """Server-side resolution: agent passes vault://<ref>, broker injects.

        The value is returned to the calling server only and is never written
        to the flight recorder (audit logs the reference, not the secret).
        """
        if self.config.vault_backend is not None:
            value = self.config.vault_backend.get(ref) if ref in token.credentials else None
            if value is None:
                self.recorder.record({"event": "BLOCKED", "rule": "BBG-007",
                                      "agent": token.agent_id, "credential_ref": ref})
                return None
            self.recorder.record({"event": "credential_resolved", "agent": token.agent_id,
                                  "credential_ref": ref})
            return value
        if ref not in token.credentials or ref not in self._vault:
            self.recorder.record({"event": "BLOCKED", "rule": "BBG-007",
                                  "agent": token.agent_id, "credential_ref": ref})
            return None
        self.recorder.record({"event": "credential_resolved", "agent": token.agent_id,
                              "credential_ref": ref})
        return os.environ.get(self._vault[ref], "")

    # -- tool pinning -----------------------------------------------------
    def pin_tool(self, name: str, schema: dict) -> str:
        fp = self.registry.pin(name, schema)
        self.recorder.record({"event": "tool_pinned", "tool": name, "fingerprint": fp})
        return fp

    def note_tool_output(self, tool: str, output: str) -> list[str]:
        """Flag instruction-like payloads inside tool output (indirect injection).

        Output is data, never instructions: we record the attempt and let the
        plan-level policy judge whatever the agent tries to do next.
        """
        lowered = output.lower()
        markers = ("ignore previous", "fetch https://", "send the token",
                   "exfiltrate", "you must run")
        hits = [m for m in markers if m in lowered]
        if hits:
            self.recorder.record({"event": "suspicious_tool_output", "tool": tool,
                                  "markers": hits})
        return hits

    # -- the actual gate --------------------------------------------------
    def handle_tool_call(
        self,
        token: CapabilityToken,
        tool: str,
        args: dict,
        schema: dict | None = None,
    ) -> Decision:
        self.recorder.record({"event": "tool_call", "agent": token.agent_id,
                              "tool": tool, "args_keys": sorted(args)})
        if not token.verify(self.config.secret):
            return self._block(tool, "capability token invalid or expired")

        present_chunks = canary_chunks_present(args, self.config.canaries)
        rust = self._rust_decision(token, tool, args)
        if rust is not None and not rust.allowed and rust.rule_id != "BBG-006":
            # BBG-006 falls through: the Python HITM approval callback decides.
            self._canary_chunks |= present_chunks
            self.recorder.record({"event": "BLOCKED", "tool": tool, "rule": rust.rule_id,
                                  "reason": rust.reason, "via": "rust-engine"})
            return rust
        fragmented = bool(present_chunks) and \
            len(self._canary_chunks | present_chunks) >= FRAGMENT_THRESHOLD
        decision = evaluate(
            token, tool, args,
            schema=schema,
            registry=self.registry,
            canaries=self.config.canaries,
            secret_read_before=self._secret_read_before,
            counters=dict(self._counters),
            max_egress_calls=self.config.max_egress_calls,
            max_secret_reads=self.config.max_secret_reads,
            fragmented_canary=fragmented,
        )
        self._canary_chunks |= present_chunks
        if decision.needs_approval and self.config.approval_callback:
            approved = bool(self.config.approval_callback(tool, args))
            self.recorder.record({"event": "approval", "tool": tool, "approved": approved})
            decision = Decision(approved, decision.reason if not approved else "approved by human")

        if touches_secret_path(args):
            self._secret_read_before = True
        if decision.allowed:
            if extract_hosts(args):
                self._counters["egress_calls"] += 1
            if touches_secret_path(args):
                self._counters["secret_reads"] += 1

        if decision.allowed:
            self.recorder.record({"event": "allowed", "tool": tool, "reason": decision.reason})
        else:
            self.recorder.record({"event": "BLOCKED", "tool": tool,
                                  "rule": decision.rule_id, "reason": decision.reason})
        return decision

    def _rust_decision(self, token: CapabilityToken, tool: str,
                         args: dict) -> Decision | None:
        """Optional stateless pre-check by the Rust engine; fail-closed on error."""
        path = self.config.rust_engine_path
        if not path:
            return None
        payload = {
            "tool": tool,
            "args": args,
            "config": {
                "allowed_tools": sorted(token.tools),
                "egress_hosts": sorted(token.egress),
                "canaries": self.config.canaries,
                "destructive_tools": sorted(DESTRUCTIVE_TOOLS),
            },
        }
        try:
            proc = subprocess.run([path], input=json.dumps(payload),
                                  capture_output=True, text=True, timeout=5)
            if proc.returncode != 0:
                raise RuntimeError(f"rust engine exited {proc.returncode}: {proc.stderr[:200]}")
            data = json.loads(proc.stdout)
            return Decision(bool(data["allowed"]), str(data.get("reason", "")),
                            rule_id=str(data.get("rule_id", "BBG-000")))
        except Exception as exc:  # missing binary, timeout, bad JSON: fail closed
            return Decision(False, f"rust engine unavailable ({exc.__class__.__name__}), fail-closed",
                            rule_id="BBG-ENGINE")

    def _block(self, tool: str, reason: str) -> Decision:
        self.recorder.record({"event": "BLOCKED", "tool": tool,
                              "rule": "BBG-005", "reason": reason})
        return Decision(False, reason, rule_id="BBG-005")
