"""CLI: python -m blackboxgate bench|demo|verify <log>|replay <log>|dashboard <log> [out.html]|serve

Signed logs (written by a Gateway) verify with BBG_SECRET env var.
serve env: BBG_UPSTREAM, BBG_PORT (8765), BBG_TOOLS (comma list),
BBG_CREDENTIALS (comma list of vault refs the gateway token may resolve).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

from .bench import format_report, run_benchmark
from .dashboard import dashboard_from_log
from .recorder import FlightRecorder, render_timeline


def _load(path: str) -> FlightRecorder:
    return FlightRecorder.load_and_verify(path, secret=os.environ.get("BBG_SECRET"))


def _serve() -> int:
    from .gateway import Gateway
    from .http_gateway import serve

    tools = {t.strip() for t in os.environ.get(
        "BBG_TOOLS", "search,fetch_url,read_file,write_report,run_tests").split(",") if t.strip()}
    creds = {c.strip() for c in os.environ.get("BBG_CREDENTIALS", "").split(",") if c.strip()}
    from .gateway import GatewayConfig

    gateway = Gateway(GatewayConfig(recorder_path=os.environ.get("BBG_LOG") or None))
    for ref in creds:  # env-backed broker refs: BBG_VAULT_<REF> -> env var name
        env_var = os.environ.get(f"BBG_VAULT_{ref.upper()}")
        if env_var:
            gateway.register_credential(ref, env_var)
    token = gateway.issue_token("http-gateway", tools, credentials=creds)
    serve(gateway, token, os.environ.get("BBG_UPSTREAM") or None,
          port=int(os.environ.get("BBG_PORT", "8765")))
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    cmd = argv[0] if argv else "bench"
    if cmd == "bench":
        print(format_report(run_benchmark()))
        return 0
    if cmd == "demo":
        import demo as demo_module

        demo_module.main()
        return 0
    if cmd == "verify" and len(argv) == 2:
        _load(argv[1])
        print(f"OK: {argv[1]} hash-chain intact")
        return 0
    if cmd == "replay" and len(argv) == 2:
        print(render_timeline(_load(argv[1]).entries))
        return 0
    if cmd == "dashboard" and len(argv) in (2, 3):
        html_text = dashboard_from_log(argv[1], secret=os.environ.get("BBG_SECRET"))
        out = Path(argv[2]) if len(argv) == 3 else Path("dashboard.html")
        out.write_text(html_text, encoding="utf-8")
        print(f"OK: wrote {out} ({len(html_text)} bytes)")
        return 0
    if cmd == "serve":
        return _serve()
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
