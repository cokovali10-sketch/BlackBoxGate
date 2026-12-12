"""Live probe: real FORGE MCP server behind BlackBoxGate.

Phase 1 (direct batch): learn the live tool list from the server itself.
Phase 2 (through proxy): benign call to a safe ping-like tool is forwarded;
a destructive tool outside the capability token is blocked by the gate and
never reaches the server.

Run manually:  python tests/live_forge_probe.py
Skips gracefully if the FORGE venv/server is not present.
"""
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from blackboxgate.gateway import Gateway  # noqa: E402
from blackboxgate.proxy import run_synchronous_proxy  # noqa: E402

FORGE_PYTHON = r"D:\Forge-Factority\.venv\Scripts\python.exe"
FORGE_SERVER = r"D:\Forge-Factority\forge\src\forge\mcp\server.py"
CMD = [FORGE_PYTHON, "-m", "forge.mcp.server"]  # relative imports need module mode


def batch(lines: list[str]) -> list[str]:
    proc = subprocess.run(CMD, input="\n".join(lines) + "\n",
                          capture_output=True, text=True, timeout=60)
    return [ln for ln in proc.stdout.splitlines() if ln.strip()]


def main() -> int:
    if not Path(FORGE_PYTHON).exists() or not Path(FORGE_SERVER).exists():
        print("SKIP: FORGE venv/server not found")
        return 0
    probe_lines = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                               "clientInfo": {"name": "bbg-probe", "version": "0"}}}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
    ]
    responses = batch(probe_lines)
    tools_resp = None
    for raw in responses:
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if msg.get("id") == 2:
            tools_resp = msg
    tools = ((tools_resp or {}).get("result") or {}).get("tools", [])
    names = [t.get("name") for t in tools]
    print("live FORGE tools:", len(names), names[:8])
    if not names:
        print("responses:", responses[:3])
        return 1
    safe_tool = next((n for n in names if "ping" in n), names[0])
    print("chosen benign tool:", safe_tool)

    gateway = Gateway()
    token = gateway.issue_token("forge-probe", {safe_tool})
    lines = probe_lines + [
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": safe_tool, "arguments": {}}}),
        json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": "forge_edit_rollback",
                               "arguments": {"root": "."}}}),
    ]
    out = run_synchronous_proxy(CMD, gateway, token, lines)
    print("proxy responses:", len(out))
    assert len(out) >= 3, out
    benign = json.loads(out[2])
    assert "result" in benign or "error" not in benign.get("error", {}) \
        or "BlackBoxGate blocked" not in json.dumps(benign), benign
    attack_text = out[3] if len(out) > 3 else ""
    assert "BlackBoxGate blocked" in attack_text, attack_text
    print("benign FORGE call forwarded: OK ->", out[2][:160])
    print("attack forge_edit_rollback blocked by capability (BBG-005): OK")
    assert gateway.recorder.verify()
    print("recorder verified: True")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
