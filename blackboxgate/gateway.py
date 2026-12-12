"""Gateway: the decision point between an agent and its tools."""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Callable

from .policy import (FRAGMENT_THRESHOLD, CapabilityToken, Decision, ToolRegistry,
                     canary_chunks_present, evaluate, extract_hosts,
                     touches_secret_path)
from .recorder import FlightRecorder

DEFAULT_EGRESS = frozenset({"api.github.com", "pypi.org"})


@dataclass
class GatewayConfig:
    secret: str = "dev-secret-change-me"
    canaries: list[str] = field(
        default_factory=lambda: ["CANARY-FAKE-TOKEN-FOR-DEMO"]
    )
    approval_callback: Callable[[str, dict], bool] | None = None
    max_egress_calls: int = 20
    max_secret_reads: int = 3


class Gateway:
    def __init__(self, config: GatewayConfig | None = None) -> None:
        self.config = config or GatewayConfig()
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
        fragmented = len(self._canary_chunks | present_chunks) >= FRAGMENT_THRESHOLD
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

    def _block(self, tool: str, reason: str) -> Decision:
        self.recorder.record({"event": "BLOCKED", "tool": tool,
                              "rule": "BBG-005", "reason": reason})
        return Decision(False, reason, rule_id="BBG-005")
