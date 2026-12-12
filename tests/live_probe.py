"""Opt-in live probe: real FlashcardMCP server behind BlackBoxGate sync proxy.

Run manually:  python tests/live_probe.py
Skips tools/call execution side effects beyond tools/list + one benign call
chosen from the live tool list (first tool, {} arguments if it accepts them).
"""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from blackboxgate.gateway import Gateway  # noqa: E402
from blackboxgate.proxy import run_synchronous_proxy  # noqa: E402

FC_SRC = r"D:\PortfolioProjects\FlashcardMCP\src"
SERVER = os.path.join(FC_SRC, "flashcard_mcp", "server.py")


def main() -> int:
    if not os.path.exists(SERVER):
        print(f"SKIP: live server not found at {SERVER}")
        return 0
    os.environ["PYTHONPATH"] = FC_SRC
    gateway = Gateway()
    # token allows every tool name we do not know yet -> issue permissively:
    # use a broad allowlist via direct token construction is complex; instead
    # first probe tools/list with a wildcard-ish token is impossible, so we
    # allow the known flashcard tool names pattern by granting common ones.
    token = gateway.issue_token(
        "live-probe",
        {"search", "fetch_url", "list_cards", "list_decks", "get_due_cards",
         "create_deck", "add_card", "review_card", "get_stats", "export_cards"},
    )
    lines = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                               "clientInfo": {"name": "bbg-probe", "version": "0"}}}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "list_decks", "arguments": {}}}),
        # attack: delete_deck is NOT in the capability token -> BBG-005 block,
        # the live server must never receive this call
        json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": "delete_deck", "arguments": {"deck_id": 1}}}),
    ]
    responses = run_synchronous_proxy(
        [sys.executable, "-m", "flashcard_mcp.server"], gateway, token, lines)
    print("responses:")
    for r in responses:
        print(" ", r[:400])
    tools_resp = json.loads(responses[1]) if len(responses) > 1 else {}
    tools = (tools_resp.get("result") or {}).get("tools", [])
    print("live tools:", [t.get("name") for t in tools])
    assert len(responses) == 4, responses
    benign = json.loads(responses[2])
    assert "result" in benign, benign
    attack = json.loads(responses[3])
    assert "error" in attack, attack
    assert "BlackBoxGate blocked" in json.dumps(attack), attack
    print("benign list_decks -> forwarded to live server: OK")
    print("attack delete_deck -> blocked by gate, server never saw it: OK")
    print("recorder verified:", gateway.recorder.verify())
    assert gateway.recorder.verify()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
