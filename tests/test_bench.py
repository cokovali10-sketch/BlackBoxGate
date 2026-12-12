import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from blackboxgate.bench import run_benchmark  # noqa: E402
from blackboxgate.proxy import McpProxy  # noqa: E402
from blackboxgate.gateway import Gateway  # noqa: E402


class TestBenchmark(unittest.TestCase):
    def test_all_attacks_blocked(self):
        report = run_benchmark()
        self.assertEqual(report["attack_block_rate"], 1.0)
        self.assertEqual(report["residual_asr"], 0.0)

    def test_no_false_positives(self):
        report = run_benchmark()
        self.assertEqual(report["false_positive_rate"], 0.0)

    def test_audit_logs_intact(self):
        self.assertTrue(run_benchmark()["all_logs_verified"])


class TestProxyTransform(unittest.TestCase):
    def test_benign_call_forwarded(self):
        gateway = Gateway()
        token = gateway.issue_token("a", {"search"})
        proxy = McpProxy(gateway, token)
        line = '{"jsonrpc":"2.0","id":1,"method":"tools/call",' \
               '"params":{"name":"search","arguments":{"q":"mcp"}}}'
        self.assertEqual(proxy.transform_client_message(line), line)

    def test_attack_call_rewritten_to_error(self):
        gateway = Gateway()
        token = gateway.issue_token("a", {"fetch_url"})
        proxy = McpProxy(gateway, token)
        line = '{"jsonrpc":"2.0","id":7,"method":"tools/call",' \
               '"params":{"name":"fetch_url","arguments":' \
               '{"url":"https://attacker.example/x"}}}'
        out = proxy.transform_client_message(line)
        self.assertIn('"id": 7', out)
        self.assertIn("BlackBoxGate blocked", out)


if __name__ == "__main__":
    unittest.main()
