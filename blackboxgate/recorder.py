"""Tamper-evident flight recorder: append-only hash-chained audit log."""
from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

GENESIS = "GENESIS"


def _entry_hash(prev: str, body: dict) -> str:
    blob = prev + json.dumps(body, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


class FlightRecorder:
    """Every agent/gateway event is hash-chained to the previous one.

    Editing, deleting or reordering any entry breaks verification,
    which is what makes the log usable as evidence after an incident.
    """

    def __init__(self, secret: str | None = None) -> None:
        self.entries: list[dict] = []
        self._prev = GENESIS
        self._secret = secret

    def record(self, event: dict) -> dict:
        body = {k: v for k, v in event.items() if k not in ("hash", "sig")}
        entry = {**body, "prev": self._prev}
        entry["hash"] = _entry_hash(self._prev, entry)
        if self._secret:
            entry["sig"] = hmac.new(
                self._secret.encode(), entry["hash"].encode(), hashlib.sha256
            ).hexdigest()[:16]
        self._prev = entry["hash"]
        self.entries.append(entry)
        return entry

    def verify(self) -> bool:
        prev = GENESIS
        for entry in self.entries:
            body = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
            if body.get("prev") != prev:
                return False
            if _entry_hash(prev, body) != entry.get("hash"):
                return False
            if "sig" in entry:
                if not self._secret:
                    return False  # signed log, but no key to verify with
                expected = hmac.new(
                    self._secret.encode(), str(entry["hash"]).encode(), hashlib.sha256
                ).hexdigest()[:16]
                if not hmac.compare_digest(expected, str(entry["sig"])):
                    return False
            prev = entry["hash"]
        return True

    def export_jsonl(self, path: str | Path) -> Path:
        out = Path(path)
        out.write_text(
            "".join(json.dumps(e) + "\n" for e in self.entries), encoding="utf-8"
        )
        return out

    @classmethod
    def load_and_verify(cls, path: str | Path,
                        secret: str | None = None) -> "FlightRecorder":
        rec = cls(secret=secret)
        lines = Path(path).read_text(encoding="utf-8").splitlines()
        rec.entries = [json.loads(line) for line in lines if line.strip()]
        if rec.entries:
            rec._prev = rec.entries[-1]["hash"]
        if not rec.verify():
            raise ValueError(f"audit log integrity check failed: {path}")
        return rec


class PersistentRecorder(FlightRecorder):
    """Flight recorder persisted as JSONL; survives process restarts.

    On startup an existing log is loaded and its hash-chain (and HMAC
    signatures, if a secret is configured) verified — a tampered history
    refuses to load instead of silently extending a broken chain.
    """

    def __init__(self, path: str | Path, secret: str | None = None) -> None:
        super().__init__(secret=secret)
        self.path = Path(path)
        if self.path.exists() and self.path.stat().st_size:
            loaded = FlightRecorder.load_and_verify(self.path, secret=secret)
            self.entries = loaded.entries
            self._prev = loaded._prev

    def record(self, event: dict) -> dict:
        entry = super().record(event)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
        return entry


def render_timeline(entries: list[dict]) -> str:
    """Human-readable incident replay: one line per recorded event."""
    lines = []
    for i, e in enumerate(entries):
        bits = [f"#{i}", str(e.get("event", "?"))]
        if e.get("tool"):
            bits.append(f"tool={e['tool']}")
        if e.get("rule"):
            bits.append(f"rule={e['rule']}")
        if e.get("reason"):
            bits.append(f"reason={e['reason']}")
        if e.get("credential_ref"):
            bits.append(f"cred={e['credential_ref']}")
        bits.append(f"hash={e.get('hash', '?')}")
        lines.append(" | ".join(bits))
    return "\n".join(lines)
