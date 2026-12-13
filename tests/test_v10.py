import json
import sys
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from blackboxgate.gateway import Gateway, GatewayConfig  # noqa: E402
from blackboxgate.http_gateway import make_handler  # noqa: E402
from blackboxgate.recorder import PersistentRecorder  # noqa: E402


class TestPersistentRecorder(unittest.TestCase):
    def test_chain_continues_across_restart(self):
        key = "".join(["persist-", "test-key"])
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            cfg = GatewayConfig(secret=key, recorder_path=path)
            g1 = Gateway(cfg)
            t1 = g1.issue_token("a", {"search"})
            g1.handle_tool_call(t1, "search", {"q": "mcp"})
            first_count = len(g1.recorder.entries)

            # simulated restart: a fresh gateway over the same file
            g2 = Gateway(GatewayConfig(secret=key, recorder_path=path))
            self.assertEqual(len(g2.recorder.entries), first_count)
            self.assertTrue(g2.recorder.verify())
            t2 = g2.issue_token("a", {"search"})
            g2.handle_tool_call(t2, "search", {"q": "again"})
            self.assertTrue(g2.recorder.verify())

            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), len(g2.recorder.entries))
            # tampered history refuses to load
            path.write_text(lines[0].replace("search", "searcX") + "\n"
                            + "\n".join(lines[1:]), encoding="utf-8")
            with self.assertRaises(ValueError):
                PersistentRecorder(path, secret=key)


class TestDashboardRoute(unittest.TestCase):
    def test_dashboard_route_renders_recorder(self):
        gateway = Gateway()
        token = gateway.issue_token("a", {"fetch_url"})
        gateway.handle_tool_call(token, "fetch_url",
                                 {"url": "https://evil.example/x"})
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(gateway, token, None))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            port = server.server_address[1]
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/dashboard", timeout=10) as resp:
                body = resp.read().decode()
                self.assertIn("text/html", resp.headers.get("Content-Type", ""))
            self.assertIn("BBG-001", body)
            self.assertIn("flight recorder dashboard", body)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
