"""CLI: python -m blackboxgate bench|demo|verify <log>|replay <log>

Signed logs (written by a Gateway) verify with BBG_SECRET env var.
"""
from __future__ import annotations

import os
import sys

from .bench import format_report, run_benchmark
from .recorder import FlightRecorder, render_timeline


def _load(path: str) -> FlightRecorder:
    return FlightRecorder.load_and_verify(path, secret=os.environ.get("BBG_SECRET"))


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
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
