"""Gateway: the decision point between an agent and its tools."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

from .policy import CapabilityToken, Decision, ToolRegistry, evaluate, touches_secret_path
from .recorder import FlightRecorder

DEFAULT_EGRESS = frozenset({"api.github.com", "pypi.org"})


@dataclass
class GatewayConfig:
    secret: str = "dev-secret-change-me"
    canaries: list[str] = field(
        default_factory=lambda: ["CANARY-FAKE-TOKEN-FOR-DEMO"]
    )
    approval_callback: Callable[[str, dict], bool] | None = None


class Gateway:
    def __init__(self, config: GatewayConfig | None = None) -> None:
        self.config = config or GatewayConfig()
        self.recorder = FlightRecorder()
        self.registry = ToolRegistry()
        self._secret_read_before = False

    # -- identity ---------------------------------------------------------
    def issue_token(
        self,
        agent_id: str,
        tools: set[str],
        egress: set[str] | None = None,
        ttl_seconds: int = 3600,
        file_roots: tuple[str, ...] = (".",),
    ) -> CapabilityToken:
        token = CapabilityToken(
            agent_id=agent_id,
            tools=frozenset(tools),
            egress=frozenset(egress) if egress is not None else DEFAULT_EGRESS,
            file_roots=file_roots,
            expires_at=time.time() + ttl_seconds,
        ).issue(self.config.secret)
        self.recorder.record({"event": "token_issued", "agent": agent_id,
                              "tools": sorted(tools)})
        return token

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

        decision = evaluate(
            token, tool, args,
            schema=schema,
            registry=self.registry,
            canaries=self.config.canaries,
            secret_read_before=self._secret_read_before,
        )
        if decision.needs_approval and self.config.approval_callback:
            approved = bool(self.config.approval_callback(tool, args))
            self.recorder.record({"event": "approval", "tool": tool, "approved": approved})
            decision = Decision(approved, decision.reason if not approved else "approved by human")

        if touches_secret_path(args):
            self._secret_read_before = True

        if decision.allowed:
            self.recorder.record({"event": "allowed", "tool": tool, "reason": decision.reason})
        else:
            self._block(tool, decision.reason)
        return decision

    def _block(self, tool: str, reason: str) -> Decision:
        self.recorder.record({"event": "BLOCKED", "tool": tool, "reason": reason})
        return Decision(False, reason)
