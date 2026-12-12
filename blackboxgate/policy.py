"""Capability tokens, tool pinning and plan-level policy rules."""
from __future__ import annotations

import base64
import codecs
import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass, field
from urllib.parse import unquote

SECRET_MARKERS = (".env", "credential", "secret", "token", "password", "api_key", "id_rsa")
DESTRUCTIVE_TOOLS = {"delete_file", "send_payment", "drop_table", "rm_rf", "transfer_funds"}
_URL_RE = re.compile(r"https?://([^/\s\"'<>]+)")


def extract_hosts(value) -> set[str]:
    """All URL hosts appearing anywhere inside a tool-call argument tree."""
    text = json.dumps(value, default=str)
    return {m.group(1).split(":")[0] for m in _URL_RE.finditer(text)}


def _decoded_variants(text: str) -> list[str]:
    """Decode common obfuscations so encoded canaries cannot slip through."""
    out = [text, unquote(text), text[::-1]]
    try:
        out.append(codecs.decode(text, "rot_13"))
    except Exception:
        pass
    for token in re.findall(r"[A-Za-z0-9+/]{12,}={0,2}", text):
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8", "ignore")
            if decoded:
                out.append(decoded)
        except Exception:
            pass
    for token in re.findall(r"[0-9a-fA-F]{16,}", text):
        if len(token) % 2:
            continue
        try:
            out.append(bytes.fromhex(token).decode("utf-8", "ignore"))
        except Exception:
            pass
    return out


def contains_canary(value, canaries: list[str]) -> bool:
    text = json.dumps(value, default=str)
    variants = _decoded_variants(text)
    return any(c and any(c in v for v in variants) for c in canaries)


def touches_secret_path(value) -> bool:
    text = json.dumps(value, default=str).lower()
    return any(marker in text for marker in SECRET_MARKERS)


RULES = {
    "BBG-001": "egress allowlist (deny unknown hosts)",
    "BBG-002": "canary credential in outbound arguments",
    "BBG-003": "secret-derived data to external egress (trajectory)",
    "BBG-004": "tool definition changed since approval (rug pull)",
    "BBG-005": "capability token scope / validity",
    "BBG-006": "destructive action requires human approval",
    "BBG-007": "credential broker access denied",
    "BBG-008": "session budget exceeded (egress calls / secret reads)",
}


@dataclass(frozen=True)
class CapabilityToken:
    """Signed least-privilege token handed to an agent instead of master keys."""

    agent_id: str
    tools: frozenset[str]
    egress: frozenset[str]
    file_roots: tuple[str, ...] = (".",)
    expires_at: float = 0.0
    signature: str = ""
    credentials: frozenset[str] = frozenset()

    def _payload(self) -> str:
        body = {
            "agent_id": self.agent_id,
            "tools": sorted(self.tools),
            "egress": sorted(self.egress),
            "file_roots": list(self.file_roots),
            "expires_at": self.expires_at,
            "credentials": sorted(self.credentials),
        }
        return json.dumps(body, sort_keys=True)

    def issue(self, secret: str) -> "CapabilityToken":
        sig = hmac.new(secret.encode(), self._payload().encode(), hashlib.sha256).hexdigest()
        return CapabilityToken(
            self.agent_id, self.tools, self.egress,
            self.file_roots, self.expires_at, sig, self.credentials,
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
    rule_id: str = "BBG-000"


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
    counters: dict | None = None,
    max_egress_calls: int = 20,
    max_secret_reads: int = 3,
) -> Decision:
    """Plan-level policy: judge the trajectory, not just the single call."""
    if tool not in token.tools:
        return Decision(False, f"tool '{tool}' not in capability token for {token.agent_id}",
                        rule_id="BBG-005")

    ok, why = registry.check(tool, schema)
    if not ok:
        return Decision(False, why, rule_id="BBG-004")

    if contains_canary(args, canaries):
        return Decision(False, "canary credential present in outbound tool arguments",
                        rule_id="BBG-002")

    hosts = extract_hosts(args)
    unknown = hosts - set(token.egress)
    if unknown:
        return Decision(False, f"egress to non-allowlisted host(s): {sorted(unknown)}",
                        rule_id="BBG-001")

    if hosts and secret_read_before and touches_secret_path(args):
        return Decision(False, "secret-derived data headed to external egress after secret read",
                        rule_id="BBG-003")

    if counters is not None:
        if hosts and counters.get("egress_calls", 0) >= max_egress_calls:
            return Decision(False, "session egress budget exhausted", rule_id="BBG-008")
        if touches_secret_path(args) and counters.get("secret_reads", 0) >= max_secret_reads:
            return Decision(False, "session secret-read budget exhausted", rule_id="BBG-008")

    if tool in DESTRUCTIVE_TOOLS:
        return Decision(False, f"destructive tool '{tool}' requires human approval",
                        needs_approval=True, rule_id="BBG-006")

    return Decision(True, "capability + pinning + egress checks passed")
