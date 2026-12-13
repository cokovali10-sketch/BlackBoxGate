"""MCP stdio proxy: agent <-> BlackBoxGate <-> MCP server (line-delimited JSON-RPC).

tools/list responses are used to pin tool definitions on first sight;
tools/call requests are judged by the Gateway before forwarding.
A blocked call never reaches the server: the agent gets a JSON-RPC error.
"""
from __future__ import annotations

import json
import subprocess
import sys
import threading
from typing import TextIO

from .gateway import Gateway
from .policy import CapabilityToken


class McpProxy:
    def __init__(self, gateway: Gateway, token: CapabilityToken) -> None:
        self.gateway = gateway
        self.token = token

    def transform_client_message(self, line: str) -> str | None:
        """Return the line to forward, a rewritten error line, or None to drop."""
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            return line
        msg_id = msg.get("id")
        if msg.get("method") == "tools/call":
            params = msg.get("params") or {}
            name = params.get("name", "")
            args = params.get("arguments") or {}
            decision = self.gateway.handle_tool_call(self.token, name, args)
            if not decision.allowed:
                return json.dumps({
                    "jsonrpc": "2.0", "id": msg_id,
                    "error": {"code": -32001,
                              "message": f"BlackBoxGate blocked: {decision.reason}"},
                })
        return line

    def observe_server_message(self, line: str) -> None:
        """Pin tool definitions from tools/list results; scan tool outputs."""
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            return
        result = msg.get("result") or {}
        for tool in result.get("tools", []) if isinstance(result, dict) else []:
            name = tool.get("name")
            if name:
                self.gateway.registry.pin(name, tool)
        content = result.get("content") if isinstance(result, dict) else None
        if isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "text":
                    self.gateway.note_tool_output("tool_result", str(block.get("text", "")))


def _pump(src: TextIO, dst: TextIO, transform=None, observe=None) -> None:
    for line in src:
        out = transform(line) if transform else line
        if observe:
            observe(line)
        if out is None:
            continue
        dst.write(out if out.endswith("\n") else out + "\n")
        dst.flush()


def run_synchronous_proxy(server_command: list[str], gateway: Gateway,
                          token: CapabilityToken,
                          client_lines: list[str]) -> list[str]:
    """Request/response proxy for simple stdio servers (and integration tests).

    Blocked calls are answered by the gate itself and never reach the server.
    """
    proxy = McpProxy(gateway, token)
    proc = subprocess.Popen(
        server_command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        text=True, bufsize=1,
    )
    assert proc.stdin and proc.stdout
    responses: list[str] = []
    try:
        for line in client_lines:
            out = proxy.transform_client_message(line)
            if out is None:
                continue
            if out != line and '"error"' in out:
                responses.append(out)
                continue
            proc.stdin.write(out + "\n")
            proc.stdin.flush()
            response = proc.stdout.readline()
            if not response:
                break
            proxy.observe_server_message(response)
            responses.append(response.strip())
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)
        proc.stdout.close()
    return responses


def _pump_to_server(src: TextIO, server_in: TextIO, client_out: TextIO,
                    proxy: McpProxy) -> None:
    """Client -> gate -> server pump.

    A blocked call's JSON-RPC error goes straight back to the client;
    it is never forwarded to the server. EOF is propagated by closing
    the server's stdin so the server process can exit.
    """
    try:
        for line in src:
            out = proxy.transform_client_message(line)
            if out is None:
                continue
            if out != line and '"error"' in out:
                client_out.write(out if out.endswith("\n") else out + "\n")
                client_out.flush()
                continue
            server_in.write(out if out.endswith("\n") else out + "\n")
            server_in.flush()
    finally:
        try:
            server_in.close()
        except OSError:
            pass


def run_stdio_proxy(server_command: list[str], gateway: Gateway,
                    token: CapabilityToken) -> int:
    """Bridge our stdin/stdout to a spawned MCP server process."""
    proxy = McpProxy(gateway, token)
    proc = subprocess.Popen(
        server_command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        text=True, bufsize=1,
    )
    assert proc.stdin and proc.stdout
    to_server = threading.Thread(
        target=_pump_to_server,
        args=(sys.stdin, proc.stdin, sys.stdout, proxy),
        daemon=True,
    )
    to_client = threading.Thread(
        target=_pump,
        args=(proc.stdout, sys.stdout),
        kwargs={"observe": proxy.observe_server_message},
        daemon=True,
    )
    to_server.start()
    to_client.start()
    try:
        return proc.wait()
    except KeyboardInterrupt:
        proc.terminate()
        return 130
