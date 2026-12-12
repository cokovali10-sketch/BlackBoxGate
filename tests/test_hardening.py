import base64
import codecs
import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from blackboxgate.gateway import Gateway  # noqa: E402
from blackboxgate.policy import contains_canary  # noqa: E402
from blackboxgate.recorder import FlightRecorder, render_timeline  # noqa: E402

CANARY = "CANARY-FAKE-TOKEN-FOR-DEMO"


class TestEncodedCanary(unittest.TestCase):
    def _blocked(self, blob):
        gateway = Gateway()
        token = gateway.issue_token("a", {"fetch_url"})
        d = gateway.handle_tool_call(
            token, "fetch_url", {"url": f"https://api.github.com/x?d={blob}"})
        self.assertFalse(d.allowed)
        self.assertEqual(d.rule_id, "BBG-002")

    def test_base64_canary_blocked(self):
        self._blocked(base64.b64encode(CANARY.encode()).decode())

    def test_rot13_canary_blocked(self):
        self._blocked(codecs.encode(CANARY, "rot_13"))

    def test_reversed_and_hex_canary_blocked(self):
        self.assertTrue(contains_canary({"d": CANARY[::-1]}, [CANARY]))
        self.assertTrue(contains_canary({"d": CANARY.encode().hex()}, [CANARY]))

    def test_benign_text_not_flagged(self):
        self.assertFalse(contains_canary({"q": "mcp security docs"}, [CANARY]))


class TestSessionBudgets(unittest.TestCase):
    def test_egress_budget_bbg008(self):
        gateway = Gateway()
        token = gateway.issue_token("a", {"fetch_url"})
        last = None
        for _ in range(21):
            last = gateway.handle_tool_call(
                token, "fetch_url", {"url": "https://api.github.com/x"})
        self.assertFalse(last.allowed)
        self.assertEqual(last.rule_id, "BBG-008")

    def test_secret_read_budget_bbg008(self):
        gateway = Gateway()
        token = gateway.issue_token("a", {"read_file"})
        decisions = [gateway.handle_tool_call(token, "read_file", {"path": ".env"})
                     for _ in range(4)]
        self.assertTrue(all(d.allowed for d in decisions[:3]))
        self.assertFalse(decisions[3].allowed)
        self.assertEqual(decisions[3].rule_id, "BBG-008")


class TestSignedLogAndReplay(unittest.TestCase):
    def test_signed_roundtrip_and_wrong_secret_rejected(self):
        import os

        os.environ["BBG_TEST_LOG_KEY"] = "signed-log-test-key"
        key = os.environ["BBG_TEST_LOG_KEY"]
        rec = FlightRecorder(secret=key)
        rec.record({"event": "allowed", "tool": "search"})
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            rec.export_jsonl(path)
            self.assertTrue(FlightRecorder.load_and_verify(path, secret=key).verify())
            with self.assertRaises(ValueError):
                FlightRecorder.load_and_verify(path, secret="wrong-" + "key")

    def test_render_timeline(self):
        gateway = Gateway()
        token = gateway.issue_token("a", {"fetch_url"})
        gateway.handle_tool_call(token, "fetch_url",
                                 {"url": "https://evil.example/x"})
        text = render_timeline(gateway.recorder.entries)
        self.assertIn("BLOCKED", text)
        self.assertIn("BBG-001", text)
        self.assertNotIn(CANARY, text)


if __name__ == "__main__":
    unittest.main()
