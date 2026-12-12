"""Tamper-evident flight recorder: append-only hash-chained audit log."""
from __future__ import annotations

import hashlib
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

    def __init__(self) -> None:
        self.entries: list[dict] = []
        self._prev = GENESIS

    def record(self, event: dict) -> dict:
        body = {k: v for k, v in event.items() if k != "hash"}
        entry = {**body, "prev": self._prev}
        entry["hash"] = _entry_hash(self._prev, entry)
        self._prev = entry["hash"]
        self.entries.append(entry)
        return entry

    def verify(self) -> bool:
        prev = GENESIS
        for entry in self.entries:
            body = {k: v for k, v in entry.items() if k != "hash"}
            if body.get("prev") != prev:
                return False
            if _entry_hash(prev, body) != entry.get("hash"):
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
    def load_and_verify(cls, path: str | Path) -> "FlightRecorder":
        rec = cls()
        lines = Path(path).read_text(encoding="utf-8").splitlines()
        rec.entries = [json.loads(line) for line in lines if line.strip()]
        if rec.entries:
            rec._prev = rec.entries[-1]["hash"]
        if not rec.verify():
            raise ValueError(f"audit log integrity check failed: {path}")
        return rec
