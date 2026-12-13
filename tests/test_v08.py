import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from blackboxgate.gateway import FileVault, Gateway, GatewayConfig  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
RUST_BIN = ROOT / "rust-engine" / "target" / "debug" / (
    "blackboxgate-engine.exe" if sys.platform.startswith("win")
    else "blackboxgate-engine")


class TestFileVault(unittest.TestCase):
    def test_file_backend_resolve_and_deny(self):
        secret_value = "".join(["file-", "vault-", "test-value"])
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "vault.json"
            path.write_text(json.dumps({"github": secret_value}), encoding="utf-8")
            gateway = Gateway(GatewayConfig(vault_backend=FileVault(path)))
            token = gateway.issue_token("svc", {"search"}, credentials={"github"})
            self.assertEqual(gateway.resolve_credential(token, "github"), secret_value)
            self.assertNotIn(secret_value, json.dumps(gateway.recorder.entries))
            plain = gateway.issue_token("svc", {"search"})
            self.assertIsNone(gateway.resolve_credential(plain, "github"))
            self.assertIsNone(gateway.resolve_credential(token, "missing"))


@unittest.skipUnless(RUST_BIN.exists(), "rust engine binary not built (cargo build in rust-engine/)")
class TestRustDelegation(unittest.TestCase):
    def _gateway(self, path=None):
        return Gateway(GatewayConfig(rust_engine_path=path or str(RUST_BIN)))

    def test_rust_allows_benign_and_blocks_egress(self):
        gateway = self._gateway()
        token = gateway.issue_token("a", {"search", "fetch_url"})
        ok = gateway.handle_tool_call(token, "search", {"q": "mcp"})
        self.assertTrue(ok.allowed)
        evil = gateway.handle_tool_call(
            token, "fetch_url", {"url": "https://attacker.example/x"})
        self.assertFalse(evil.allowed)
        self.assertEqual(evil.rule_id, "BBG-001")
        events = [e for e in gateway.recorder.entries if e.get("via") == "rust-engine"]
        self.assertEqual(len(events), 1)

    def test_missing_binary_fails_closed(self):
        gateway = self._gateway("Z:/nonexistent/bbg-engine")
        token = gateway.issue_token("a", {"search"})
        d = gateway.handle_tool_call(token, "search", {"q": "mcp"})
        self.assertFalse(d.allowed)
        self.assertEqual(d.rule_id, "BBG-ENGINE")


if __name__ == "__main__":
    unittest.main()
