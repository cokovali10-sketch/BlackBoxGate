import sys
import time
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from blackboxgate.gateway import Gateway  # noqa: E402
from blackboxgate.policy import CapabilityToken  # noqa: E402
from blackboxgate.recorder import FlightRecorder  # noqa: E402


class TestRecorder(unittest.TestCase):
    def test_export_load_roundtrip(self):
        rec = FlightRecorder()
        rec.record({"event": "tool_call", "tool": "search"})
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            rec.export_jsonl(path)
            loaded = FlightRecorder.load_and_verify(path)
        self.assertEqual(len(loaded.entries), 1)
        self.assertTrue(loaded.verify())

    def test_tamper_detected_on_load(self):
        rec = FlightRecorder()
        rec.record({"event": "allowed", "tool": "search"})
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            rec.export_jsonl(path)
            path.write_text(path.read_text().replace("search", "searchX"),
                            encoding="utf-8")
            with self.assertRaises(ValueError):
                FlightRecorder.load_and_verify(path)


class TestTokens(unittest.TestCase):
    def setUp(self):
        self.gateway = Gateway()
        self.token = self.gateway.issue_token("agent-1", {"search"})

    def test_valid_token_verifies(self):
        self.assertTrue(self.token.verify(self.gateway.config.secret))

    def test_tampered_token_rejected(self):
        forged = replace(self.token, tools=frozenset({"search", "send_payment"}))
        self.assertFalse(forged.verify(self.gateway.config.secret))

    def test_expired_token_rejected(self):
        expired = CapabilityToken(
            agent_id="agent-1", tools=frozenset({"search"}),
            egress=frozenset(), expires_at=time.time() - 1,
        ).issue(self.gateway.config.secret)
        self.assertFalse(expired.verify(self.gateway.config.secret))


if __name__ == "__main__":
    unittest.main()
