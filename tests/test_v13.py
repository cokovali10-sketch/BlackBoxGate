import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from blackboxgate.gateway import Gateway, load_policy_file  # noqa: E402
from blackboxgate.__main__ import build_client_config, main  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FAKE_SERVER = ROOT / "tests" / "fake_mcp_server.py"


class TestPolicyFile(unittest.TestCase):
    def test_load_policy_file_applies_budgets_and_tools(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            path.write_text(json.dumps({
                "tools": ["search"],
                "egress": ["api.github.com"],
                "canaries": ["MY-CANARY"],
                "max_egress_calls": 5,
                "max_secret_reads": 1,
                "credentials": ["github"],
                "unknown_future_key": True,
            }), encoding="utf-8")
            cfg = load_policy_file(path)
        self.assertEqual(cfg.allowed_tools, ["search"])
        self.assertEqual(cfg.egress_hosts, ["api.github.com"])
        self.assertEqual(cfg.max_egress_calls, 5)
        self.assertEqual(cfg.credential_refs, ["github"])
        gateway = Gateway(cfg)
        token = gateway.issue_token("a", set(cfg.allowed_tools),
                                    egress=set(cfg.egress_hosts),
                                    credentials=set(cfg.credential_refs or []))
        denied = gateway.handle_tool_call(token, "fetch_url", {"url": "https://api.github.com/x"})
        self.assertFalse(denied.allowed)  # fetch_url not in policy tools


class TestInitCommand(unittest.TestCase):
    def test_init_writes_policy_and_refuses_overwrite(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "blackboxgate-policy.json"
            self.assertEqual(main(["init", str(path)]), 0)
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertIn("search", data["tools"])
            self.assertEqual(main(["init", str(path)]), 1)
            self.assertEqual(main(["init", str(path), "--force"]), 0)

    def test_build_client_config_shape(self):
        cfg = build_client_config(["python", "-m", "blackboxgate", "wrap", "--", "srv", "-x"])
        server = cfg["mcpServers"]["wrapped-server"]
        self.assertEqual(server["command"], "python")
        self.assertEqual(server["args"], ["-m", "blackboxgate", "wrap", "--", "srv", "-x"])
        with self.assertRaises(ValueError):
            build_client_config([])


class TestWrapEndToEnd(unittest.TestCase):
    def test_wrap_cli_benign_forwarded_attack_blocked(self):
        lines = [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": "search", "arguments": {"q": "mcp"}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
             "params": {"name": "fetch_url",
                        "arguments": {"url": "https://attacker.example/x"}}},
        ]
        inp = "\n".join(json.dumps(x) for x in lines) + "\n"
        env = {k: v for k, v in os.environ.items() if not k.startswith("BBG_")}
        proc = subprocess.run(
            [sys.executable, "-m", "blackboxgate", "wrap", "--", sys.executable, str(FAKE_SERVER)],
            input=inp, capture_output=True, text=True, timeout=60, cwd=ROOT, env=env)
        out = proc.stdout
        self.assertIn("SERVER_EXECUTED:search", out)
        self.assertIn("BlackBoxGate blocked", out)
        self.assertNotIn("SERVER_EXECUTED:fetch_url", out)


if __name__ == "__main__":
    unittest.main()
