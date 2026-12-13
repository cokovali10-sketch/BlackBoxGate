"""Interactive human-in-the-middle approval for terminal (stdio) mode.

In stdio proxy mode stdout is the MCP protocol channel and stdin belongs to
the client, so prompts go to stderr and answers are read from the controlling
console directly (/dev/tty on POSIX, CONIN$ on Windows). If no console is
available the safe default applies: deny.
"""
from __future__ import annotations

import os
import sys
from typing import TextIO


def prompt_approval(tool: str, args: dict, instream: TextIO, outstream: TextIO) -> bool:
    """Ask once; only an explicit y/yes approves. EOF or anything else denies."""
    keys = ", ".join(sorted(args)) or "(no args)"
    outstream.write(f"BlackBoxGate: approval needed for tool '{tool}' (args: {keys}) [y/N] ")
    outstream.flush()
    try:
        answer = instream.readline()
    except OSError:
        return False
    return answer.strip().lower() in ("y", "yes")


def _open_console() -> TextIO | None:
    candidates = ["CONIN$"] if os.name == "nt" else ["/dev/tty"]
    candidates.append("/dev/tty")
    for candidate in candidates:
        try:
            return open(candidate, "r", encoding="utf-8", errors="ignore")
        except OSError:
            continue
    return None


def make_tty_approval():
    """Approval callback reading from the controlling console (lazily opened)."""
    state: dict[str, TextIO | None] = {}

    def callback(tool: str, args: dict) -> bool:
        if "stream" not in state:
            state["stream"] = _open_console()
        stream = state["stream"]
        if stream is None:
            return False  # no TTY (daemon/pipe): fail closed
        return prompt_approval(tool, args, stream, sys.stderr)

    return callback
