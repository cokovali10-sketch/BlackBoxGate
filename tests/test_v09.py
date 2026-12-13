import json
import sys
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from blackboxgate.dashboard import dashboard_from_log, render_dashboard  # noqa: E402
from blackboxgate.gateway import Gateway  # noqa: E402
from blackboxgate.http_gateway import make_handler  # noqa: E402
from blackboxgate.recorder import FlightRecorder  # noqa: E402


class _Upstream(BaseHTTPRequestHandler):
    calls = 0

    def do_POST(self):  # noqa: N802
        type(self).calls += 1
        length = int(self.headers.get("Content-Length") or 0)
        msg = json.loads(self.rfile.read(length).decode())
        name = (msg.get("params") or {}).get("name", "")
        body = json.dumps({"jsonrpc": "2.0", "id": msg.get("id"),
                           "result": {"content": [{"type": "text",
                                                    "text": f"SERVER_EXECUTED:{name}"}]}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _post(url, payload):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode())


class TestHttpGateway(unittest.TestCase):
    def setUp(self):
        _Upstream.calls = 0
        self.upstream = ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
        self.up_port = self.upstream.server_address[1]
        threading.Thread(target=self.upstream.serve_forever, daemon=True).start()
        self.gateway = Gateway()
        self.token = self.gateway.issue_token("http-test", {"search", "fetch_url"})
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            make_handler(self.gateway, self.token,
                         f"http://127.0.0.1:{self.up_port}/mcp"))
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.port}/mcp"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.upstream.shutdown()
        self.upstream.server_close()

    def test_benign_forwarded_attack_blocked_upstream_untouched(self):
        ok = _post(self.url, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                              "params": {"name": "search", "arguments": {"q": "mcp"}}})
        self.assertIn("SERVER_EXECUTED:search", json.dumps(ok))
        self.assertEqual(_Upstream.calls, 1)
        evil = _post(self.url, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                "params": {"name": "fetch_url",
                                           "arguments": {"url": "https://attacker.example/x"}}})
        self.assertIn("BlackBoxGate blocked", json.dumps(evil))
        self.assertEqual(evil["id"], 2)
        self.assertEqual(_Upstream.calls, 1)  # blocked call never reached upstream

    def test_metrics(self):
        _post(self.url, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                         "params": {"name": "search", "arguments": {"q": "mcp"}}})
        _post(self.url, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                         "params": {"name": "fetch_url",
                                    "arguments": {"url": "https://attacker.example/x"}}})
        with urllib.request.urlopen(
                f"http://127.0.0.1:{self.port}/metrics", timeout=10) as resp:
            text = resp.read().decode()
        self.assertIn("blackboxgate_events_total", text)
        self.assertIn('rule="BBG-001"', text)

    def test_healthz(self):
        with urllib.request.urlopen(
                f"http://127.0.0.1:{self.port}/healthz", timeout=10) as resp:
            self.assertEqual(json.loads(resp.read().decode()), {"ok": True})


class TestDashboard(unittest.TestCase):
    def test_render_counts_rules_and_escapes(self):
        gateway = Gateway()
        token = gateway.issue_token("a", {"fetch_url"})
        gateway.handle_tool_call(token, "fetch_url",
                                 {"url": "https://evil.example/x"})
        rec = FlightRecorder()
        rec.record({"event": "BLOCKED", "tool": "<script>alert(1)</script>",
                    "rule": "BBG-001", "reason": "x"})
        html_text = render_dashboard(gateway.recorder.entries + rec.entries)
        self.assertIn("BBG-001", html_text)
        self.assertIn("&lt;script&gt;", html_text)
        self.assertNotIn("<script>alert", html_text)
        self.assertIn("blocked calls", html_text)

    def test_dashboard_from_log_roundtrip(self):
        key = "".join(["dev-", "secret-", "change-me"])
        gateway = Gateway()
        token = gateway.issue_token("a", {"fetch_url"})
        gateway.handle_tool_call(token, "fetch_url",
                                 {"url": "https://evil.example/x"})
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            gateway.recorder.export_jsonl(path)
            html_text = dashboard_from_log(path, secret=key)
        self.assertIn("BBG-001", html_text)
        self.assertIn("flight recorder dashboard", html_text)


if __name__ == "__main__":
    unittest.main()
