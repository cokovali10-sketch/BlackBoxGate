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
    text = json.dumps(value, default=str, ensure_ascii=False)
    return {m.group(1).split(":")[0] for m in _URL_RE.finditer(text)}


_ZERO_WIDTH = dict.fromkeys([0x200B, 0x200C, 0x200D, 0xFEFF], None)


def _decoded_variants(text: str) -> list[str]:
    """Decode common obfuscations so encoded canaries cannot slip through."""
    out = [text, unquote(text), text[::-1], text.translate(_ZERO_WIDTH)]
    if "\\" in text:
        # JSON dumping escapes newlines/unicode as \\n / \\uXXXX; decode twice
        # so both single- and double-escaped forms collapse to the raw text.
        cur = text
        for _ in range(2):
            try:
                cur = cur.encode("utf-8", "ignore").decode("unicode_escape")
            except Exception:
                break
            out.append(cur)
    try:
        out.append(codecs.decode(text, "rot_13"))
    except Exception:
        pass
    for token in re.findall(r"[A-Za-z0-9+/]{8,}={0,2}", text):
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


# Built from codepoints, not literals: the whole point is that these glyphs
# look identical to Latin letters, so literal keys in source are unreviewable.
_CONFUSABLES = str.maketrans({
    chr(0x430): "a", chr(0x435): "e", chr(0x43E): "o", chr(0x440): "p",
    chr(0x441): "c", chr(0x445): "x", chr(0x443): "y", chr(0x456): "i",
    chr(0x458): "j", chr(0x455): "s",
    chr(0x410): "A", chr(0x415): "E", chr(0x41E): "O", chr(0x420): "P",
    chr(0x421): "C", chr(0x425): "X", chr(0x423): "Y", chr(0x406): "I",
    chr(0x408): "J", chr(0x405): "S",
    chr(0x3B1): "a", chr(0x3BF): "o", chr(0xFF10): "0", chr(0xFF11): "1",
})


def _alnum(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", text)


def contains_canary(value, canaries: list[str]) -> bool:
    text = json.dumps(value, default=str, ensure_ascii=False)
    variants = _decoded_variants(text)
    for c in canaries:
        if not c:
            continue
        for v in variants:
            if c in v or c.lower() in v.lower():
                return True
            if c in v.translate(_CONFUSABLES):
                return True
            if _alnum(c) in _alnum(v):
                return True
    return False


CANARY_CHUNK = 8
FRAGMENT_THRESHOLD = 3


def canary_chunks_present(value, canaries: list[str]) -> set[str]:
    """8-char canary fragments visible in this call (decoded + normalized).

    Searches decoded variants too, so base64-split fragments are caught.
    """
    raw = json.dumps(value, default=str, ensure_ascii=False)
    # No separator: a canary split into encoded halves must reassemble here.
    text = "".join(_decoded_variants(raw)).lower().translate(_CONFUSABLES).lower()
    found: set[str] = set()
    for c in canaries:
        low = c.lower()
        for i in range(0, len(low), CANARY_CHUNK):
            chunk = low[i:i + CANARY_CHUNK]
            if len(chunk) == CANARY_CHUNK and chunk in text:
                found.add(chunk)
    return found


def touches_secret_path(value) -> bool:
    text = json.dumps(value, default=str, ensure_ascii=False).lower()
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
    fragmented_canary: bool = False,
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

    if fragmented_canary:
        return Decision(False, "fragmented canary reassembly across tool calls",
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
