"""CLI: python -m blackboxgate bench|demo|verify <log>|replay <log>|dashboard <log> [out.html]|serve|wrap -- <cmd>|init [policy.json]|doctor

Signed logs (written by a Gateway) verify with BBG_SECRET env var.
serve/wrap env: BBG_POLICY (path, default ./blackboxgate-policy.json if present),
BBG_UPSTREAM, BBG_PORT (8765), BBG_TOOLS, BBG_CREDENTIALS, BBG_LOG,
BBG_APPROVAL=tty (interactive HITM approval on the console, deny otherwise).
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from .bench import format_report, run_benchmark
from .dashboard import dashboard_from_log
from .gateway import Gateway, GatewayConfig, load_policy_file
from .recorder import FlightRecorder, render_timeline

DEFAULT_TOOLS = "search,fetch_url,read_file,write_report,run_tests"
POLICY_TEMPLATE = {
    "tools": ["search", "fetch_url", "read_file", "write_report", "run_tests"],
    "egress": ["api.github.com", "pypi.org"],
    "canaries": ["CANARY-FAKE-TOKEN-FOR-DEMO"],
    "max_egress_calls": 20,
    "max_secret_reads": 3,
    "credentials": [],
}


def _load(path: str) -> FlightRecorder:
    return FlightRecorder.load_and_verify(path, secret=os.environ.get("BBG_SECRET"))


def _effective_config() -> GatewayConfig:
    """Policy file (BBG_POLICY or ./blackboxgate-policy.json) > env > defaults."""
    policy_path = os.environ.get("BBG_POLICY")
    if not policy_path and Path("blackboxgate-policy.json").exists():
        policy_path = "blackboxgate-policy.json"
    cfg = load_policy_file(policy_path) if policy_path else GatewayConfig()
    if os.environ.get("BBG_LOG") and not cfg.recorder_path:
        cfg.recorder_path = os.environ["BBG_LOG"]
    if os.environ.get("BBG_APPROVAL") == "tty" and cfg.approval_callback is None:
        from .approval import make_tty_approval

        cfg.approval_callback = make_tty_approval()
    return cfg


def _gateway_and_token(agent_id: str):
    """Shared serve/wrap setup: policy file > env > defaults."""
    cfg = _effective_config()
    gateway = Gateway(cfg)
    env_tools = {t.strip() for t in os.environ.get("BBG_TOOLS", DEFAULT_TOOLS).split(",") if t.strip()}
    tools = set(cfg.allowed_tools) if cfg.allowed_tools else env_tools
    env_creds = {c.strip() for c in os.environ.get("BBG_CREDENTIALS", "").split(",") if c.strip()}
    creds = set(cfg.credential_refs) if cfg.credential_refs else env_creds
    for ref in creds:  # env-backed broker refs: BBG_VAULT_<REF> -> env var name
        env_var = os.environ.get(f"BBG_VAULT_{ref.upper()}")
        if env_var:
            gateway.register_credential(ref, env_var)
    token = gateway.issue_token(
        agent_id, tools,
        egress=set(cfg.egress_hosts) if cfg.egress_hosts else None,
        credentials=creds)
    return gateway, token


def build_client_config(wrap_command: list[str], name: str = "wrapped-server") -> dict:
    """MCP client config snippet (Claude Code / Cursor share this shape)."""
    if not wrap_command:
        raise ValueError("wrap_command must not be empty")
    return {"mcpServers": {name: {"command": wrap_command[0], "args": list(wrap_command[1:])}}}


def _doctor() -> int:
    import urllib.error
    import urllib.request

    checks: list[tuple[str, str, str]] = []  # (status, name, detail)

    def report(status: str, name: str, detail: str) -> None:
        checks.append((status, name, detail))

    report("OK" if sys.version_info >= (3, 10) else "FAIL",
           "python", f"{sys.version_info.major}.{sys.version_info.minor} (need >=3.10)")
    cfg = None
    try:
        cfg = _effective_config()
        tools = cfg.allowed_tools or DEFAULT_TOOLS.split(",")
        report("OK", "policy", f"tools={sorted(tools)}")
    except Exception as exc:  # bad policy file etc.
        report("FAIL", "policy", f"{type(exc).__name__}: {exc}")

    log_path = os.environ.get("BBG_LOG") or (cfg.recorder_path if cfg else None)
    if log_path:
        parent = Path(log_path).expanduser().parent or Path(".")
        try:
            parent.mkdir(parents=True, exist_ok=True)
            probe = parent / ".bbg-doctor-probe"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
            report("OK", "recorder", f"writable: {log_path}")
        except OSError as exc:
            report("FAIL", "recorder", f"{type(exc).__name__}: {exc}")
    else:
        report("WARN", "recorder", "BBG_LOG unset (in-memory flight recorder)")

    rust_path = (cfg.rust_engine_path if cfg else None) or os.environ.get("BBG_RUST_ENGINE")
    if rust_path:
        report("OK" if Path(rust_path).exists() else "FAIL",
               "rust-engine", rust_path)
    else:
        report("WARN", "rust-engine", "delegation off (BBG_RUST_ENGINE unset)")

    upstream = os.environ.get("BBG_UPSTREAM")
    if upstream:
        try:
            urllib.request.urlopen(upstream, timeout=3)
            report("OK", "upstream", upstream)
        except urllib.error.HTTPError:
            report("OK", "upstream", f"{upstream} (responded with HTTP error)")
        except Exception as exc:
            report("FAIL", "upstream", f"{type(exc).__name__}: {exc}")
    else:
        report("WARN", "upstream", "BBG_UPSTREAM unset (stdio mode)")

    for status, name, detail in checks:
        print(f"[{status}] {name}: {detail}")
    return 1 if any(s == "FAIL" for s, _, _ in checks) else 0


def _init(argv: list[str]) -> int:
    path = Path(argv[0]) if argv else Path("blackboxgate-policy.json")
    if path.exists() and "--force" not in argv:
        print(f"refusing to overwrite existing {path} (pass --force)")
        return 1
    path.write_text(json.dumps(POLICY_TEMPLATE, indent=2) + "\n", encoding="utf-8")
    wrap_cmd = [sys.executable, "-m", "blackboxgate", "wrap", "--",
                "<your-mcp-server-command>", "<args...>"]
    print(f"OK: wrote {path}")
    print("MCP client config snippet (replace the server command):")
    print(json.dumps(build_client_config(wrap_cmd), indent=2))
    return 0


def _wrap(server_cmd: list[str]) -> int:
    from .proxy import run_stdio_proxy

    gateway, token = _gateway_and_token("wrap")
    return run_stdio_proxy(server_cmd, gateway, token)


def _serve() -> int:
    from .http_gateway import serve

    gateway, token = _gateway_and_token("http-gateway")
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
    if cmd == "wrap":
        tail = argv[1:]
        if tail and tail[0] == "--":
            tail = tail[1:]
        if not tail:
            print("usage: blackboxgate wrap -- <mcp-server-command> [args...]")
            return 2
        return _wrap(tail)
    if cmd == "init":
        return _init(argv[1:])
    if cmd == "doctor":
        return _doctor()
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
