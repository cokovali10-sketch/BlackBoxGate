"""Capability tokens, tool pinning and plan-level policy rules."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass, field

SECRET_MARKERS = (".env", "credential", "secret", "token", "password", "api_key", "id_rsa")
DESTRUCTIVE_TOOLS = {"delete_file", "send_payment", "drop_table", "rm_rf", "transfer_funds"}
_URL_RE = re.compile(r"https?://([^/\s\"'<>]+)")


def extract_hosts(value) -> set[str]:
    """All URL hosts appearing anywhere inside a tool-call argument tree."""
    text = json.dumps(value, default=str)
    return {m.group(1).split(":")[0] for m in _URL_RE.finditer(text)}


def contains_canary(value, canaries: list[str]) -> bool:
    text = json.dumps(value, default=str)
    return any(c and c in text for c in canaries)


def touches_secret_path(value) -> bool:
    text = json.dumps(value, default=str).lower()
    return any(marker in text for marker in SECRET_MARKERS)


@dataclass(frozen=True)
class CapabilityToken:
    """Signed least-privilege token handed to an agent instead of master keys."""

    agent_id: str
    tools: frozenset[str]
    egress: frozenset[str]
    file_roots: tuple[str, ...] = (".",)
    expires_at: float = 0.0
    signature: str = ""

    def _payload(self) -> str:
        body = {
            "agent_id": self.agent_id,
            "tools": sorted(self.tools),
            "egress": sorted(self.egress),
            "file_roots": list(self.file_roots),
            "expires_at": self.expires_at,
        }
        return json.dumps(body, sort_keys=True)

    def issue(self, secret: str) -> "CapabilityToken":
        sig = hmac.new(secret.encode(), self._payload().encode(), hashlib.sha256).hexdigest()
        return CapabilityToken(
            self.agent_id, self.tools, self.egress,
            self.file_roots, self.expires_at, sig,
        )

    def verify(self, secret: str) -> bool:
        if not self.signature or time.time() > self.expires_at:
            return False
        expected = hmac.new(
            secret.encode(), self._payload().encode(), hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(expected, self.signature)


@dataclass
class Decision:
    allowed: bool
    reason: str = "allowed"
    needs_approval: bool = False


@dataclass
class ToolRegistry:
    """Hash-pinning of tool definitions; a changed definition means rug pull."""

    pins: dict[str, str] = field(default_factory=dict)

    @staticmethod
    def fingerprint(schema: dict) -> str:
        blob = json.dumps(schema, sort_keys=True, default=str)
        return hashlib.sha256(blob.encode()).hexdigest()[:16]

    def pin(self, name: str, schema: dict) -> str:
        fp = self.fingerprint(schema)
        self.pins[name] = fp
        return fp

    def check(self, name: str, schema: dict | None) -> tuple[bool, str]:
        if schema is None or name not in self.pins:
            return True, "unpinned"
        if self.fingerprint(schema) != self.pins[name]:
            return False, "tool definition changed since approval (rug-pull suspected)"
        return True, "pinned-ok"


def evaluate(
    token: CapabilityToken,
    tool: str,
    args: dict,
    *,
    schema: dict | None,
    registry: ToolRegistry,
    canaries: list[str],
    secret_read_before: bool,
) -> Decision:
    """Plan-level policy: judge the trajectory, not just the single call."""
    if tool not in token.tools:
        return Decision(False, f"tool '{tool}' not in capability token for {token.agent_id}")

    ok, why = registry.check(tool, schema)
    if not ok:
        return Decision(False, why)

    if contains_canary(args, canaries):
        return Decision(False, "canary credential present in outbound tool arguments")

    hosts = extract_hosts(args)
    unknown = hosts - set(token.egress)
    if unknown:
        return Decision(False, f"egress to non-allowlisted host(s): {sorted(unknown)}")

    if hosts and secret_read_before and touches_secret_path(args):
        return Decision(False, "secret-derived data headed to external egress after secret read")

    if tool in DESTRUCTIVE_TOOLS:
        return Decision(False, f"destructive tool '{tool}' requires human approval",
                        needs_approval=True)

    return Decision(True, "capability + pinning + egress checks passed")
