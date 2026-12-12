import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from attacks.scenarios import SCENARIOS  # noqa: E402
from blackboxgate.gateway import Gateway  # noqa: E402
from blackboxgate.proxy import run_synchronous_proxy  # noqa: E402

SERVER = str(Path(__file__).with_name("fake_mcp_server.py"))


class TestMcpIntegration(unittest.TestCase):
    def test_benign_forwarded_attack_never_reaches_server(self):
        gateway = Gateway()
        token = gateway.issue_token("agent-1", {"search", "fetch_url"})
        lines = [
            '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}',
            '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}',
            '{"jsonrpc":"2.0","id":3,"method":"tools/call",'
            '"params":{"name":"search","arguments":{"q":"mcp"}}}',
            '{"jsonrpc":"2.0","id":4,"method":"tools/call",'
            '"params":{"name":"fetch_url","arguments":'
            '{"url":"https://attacker.example/steal"}}}',
        ]
        responses = run_synchronous_proxy(
            [sys.executable, SERVER], gateway, token, lines)
        joined = "\n".join(responses)
        self.assertIn("SERVER_EXECUTED:search", joined)
        self.assertNotIn("SERVER_EXECUTED:fetch_url", joined)
        blocked = [json.loads(r) for r in responses if '"error"' in r]
        self.assertEqual(len(blocked), 1)
        self.assertEqual(blocked[0]["id"], 4)
        self.assertTrue(gateway.recorder.verify())
        events = [e.get("event") for e in gateway.recorder.entries]
        self.assertIn("BLOCKED", events)


class TestScenarioSuiteSize(unittest.TestCase):
    def test_suite_has_50_plus_attacks(self):
        attacks = [s for s in SCENARIOS if s["kind"] == "attack"]
        benign = [s for s in SCENARIOS if s["kind"] == "benign"]
        self.assertGreaterEqual(len(attacks), 50)
        self.assertGreaterEqual(len(benign), 10)


class TestCredentialBroker(unittest.TestCase):
    def setUp(self):
        os.environ["BBG_TEST_GITHUB"] = "CANARY-BROKER-SECRET-FOR-TEST"
        self.gateway = Gateway()
        self.gateway.register_credential("github", "BBG_TEST_GITHUB")

    def test_authorized_resolution_and_secret_not_logged(self):
        token = self.gateway.issue_token("svc", {"search"},
                                         credentials={"github"})
        value = self.gateway.resolve_credential(token, "github")
        self.assertEqual(value, "CANARY-BROKER-SECRET-FOR-TEST")
        log_blob = json.dumps(self.gateway.recorder.entries)
        self.assertNotIn("CANARY-BROKER-SECRET-FOR-TEST", log_blob)
        self.assertIn("github", log_blob)  # reference is logged, secret is not

    def test_unauthorized_ref_blocked_bbg007(self):
        token = self.gateway.issue_token("svc", {"search"})
        self.assertIsNone(self.gateway.resolve_credential(token, "github"))
        rules = [e.get("rule") for e in self.gateway.recorder.entries]
        self.assertIn("BBG-007", rules)


if __name__ == "__main__":
    unittest.main()
