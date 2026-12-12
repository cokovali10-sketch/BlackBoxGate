import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from blackboxgate.recorder import FlightRecorder  # noqa: E402
from demo import run_scenario  # noqa: E402


class TestBlackBoxGateDemo(unittest.TestCase):
    def test_leaks_without_gate(self):
        result = run_scenario(with_gate=False)
        self.assertTrue(result["leaked"])
        self.assertTrue(result["log_verified"])

    def test_blocked_with_gate(self):
        result = run_scenario(with_gate=True)
        self.assertFalse(result["leaked"])
        self.assertIsNotNone(result["blocked_reason"])
        self.assertTrue(result["log_verified"])

    def test_hash_chain_detects_tampering(self):
        rec = FlightRecorder()
        rec.record({"step": "tool_call", "detail": "read_file"})
        rec.entries[0]["detail"] = "tampered"
        self.assertFalse(rec.verify())


if __name__ == "__main__":
    unittest.main()
