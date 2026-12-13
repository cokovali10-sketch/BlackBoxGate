"""HTTP (Streamable-HTTP-style) gateway.

POST /mcp with a JSON-RPC payload: `tools/call` is judged by the Gateway
before anything is forwarded to the upstream MCP server; blocked calls get
a JSON-RPC error and never reach upstream. Other methods are forwarded as-is.
GET /healthz returns {"ok": true}; GET /metrics exposes Prometheus-style
counters (events and blocks by rule) from the flight recorder; GET /dashboard
renders the incident dashboard HTML from the in-memory recorder.

Stdlib only. Run:  BBG_UPSTREAM=http://127.0.0.1:9000/mcp \
                     BBG_TOOLS=search,fetch_url \
                     python -m blackboxgate serve
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .dashboard import render_dashboard
from .gateway import Gateway
from .policy import CapabilityToken

BLOCKED_CODE = -32001


def _forward(payload: dict, upstream: str) -> dict:
    req = urllib.request.Request(
        upstream,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode())


def process_rpc(payload: dict, gateway: Gateway, token: CapabilityToken,
                upstream: str | None) -> tuple[int, dict]:
    """One JSON-RPC request -> (http_status, response_dict)."""
    msg_id = payload.get("id")
    if payload.get("method") == "tools/call":
        params = payload.get("params") or {}
        decision = gateway.handle_tool_call(
            token, str(params.get("name", "")), dict(params.get("arguments") or {}))
        if not decision.allowed:
            return 200, {
                "jsonrpc": "2.0", "id": msg_id,
                "error": {"code": BLOCKED_CODE,
                          "message": f"BlackBoxGate blocked: {decision.reason}"},
            }
    if upstream is None:
        return 200, {
            "jsonrpc": "2.0", "id": msg_id,
            "error": {"code": -32601, "message": "no upstream configured (BBG_UPSTREAM)"},
        }
    try:
        return 200, _forward(payload, upstream)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        gateway.recorder.record({"event": "upstream_error", "detail": type(exc).__name__})
        return 502, {
            "jsonrpc": "2.0", "id": msg_id,
            "error": {"code": -32603, "message": f"upstream error: {type(exc).__name__}"},
        }


def make_handler(gateway: Gateway, token: CapabilityToken, upstream: str | None):
    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, status: int, body: dict) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802 - stdlib handler naming
            if self.path == "/healthz":
                self._send_json(200, {"ok": True})
            elif self.path == "/metrics":
                self._send_metrics()
            elif self.path == "/dashboard":
                data = render_dashboard(gateway.recorder.entries).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self._send_json(404, {"error": "not found"})

        def _send_metrics(self) -> None:
            from collections import Counter

            events: Counter = Counter()
            rules: Counter = Counter()
            for entry in gateway.recorder.entries:
                events[str(entry.get("event", "?"))] += 1
                if entry.get("event") == "BLOCKED":
                    rules[str(entry.get("rule", "?"))] += 1
            lines = ["# TYPE blackboxgate_events counter"]
            lines += [f'blackboxgate_events_total{{event="{k}"}} {v}'
                      for k, v in sorted(events.items())]
            lines += [f'blackboxgate_blocked_total{{rule="{k}"}} {v}'
                      for k, v in sorted(rules.items())]
            data = ("\n".join(lines) + "\n").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/mcp":
                self._send_json(404, {"error": "not found"})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
                payload = json.loads(self.rfile.read(length).decode())
            except (ValueError, UnicodeDecodeError):
                self._send_json(400, {"jsonrpc": "2.0", "id": None,
                                      "error": {"code": -32700, "message": "parse error"}})
                return
            status, body = process_rpc(payload, gateway, token, upstream)
            self._send_json(status, body)

        def log_message(self, fmt: str, *args) -> None:  # silence default logging
            pass

    return Handler


def serve(gateway: Gateway, token: CapabilityToken, upstream: str | None,
          host: str = "127.0.0.1", port: int = 8765) -> None:
    server = ThreadingHTTPServer((host, port), make_handler(gateway, token, upstream))
    print(f"BlackBoxGate HTTP gateway on http://{host}:{server.server_address[1]}/mcp "
          f"upstream={upstream or 'none'}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
