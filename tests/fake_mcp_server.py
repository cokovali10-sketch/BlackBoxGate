"""Tiny stdio MCP-shaped JSON-RPC server used by the integration test."""
import json
import sys


def main() -> None:
    for line in sys.stdin:
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        msg_id = msg.get("id")
        method = msg.get("method", "")
        if method == "tools/list":
            result = {"tools": [
                {"name": "search", "description": "search docs"},
                {"name": "fetch_url", "description": "fetch a URL"},
            ]}
        elif method == "tools/call":
            name = (msg.get("params") or {}).get("name", "?")
            result = {"content": [{"type": "text",
                                   "text": f"SERVER_EXECUTED:{name}"}]}
        else:
            result = {"protocolVersion": "2024-11-05"}
        sys.stdout.write(json.dumps(
            {"jsonrpc": "2.0", "id": msg_id, "result": result}) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
