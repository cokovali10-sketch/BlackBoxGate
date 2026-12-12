"""CLI: python -m blackboxgate bench|demo|verify <log.jsonl>"""
from __future__ import annotations

import sys

from .bench import format_report, run_benchmark
from .recorder import FlightRecorder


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
        FlightRecorder.load_and_verify(argv[1])
        print(f"OK: {argv[1]} hash-chain intact")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
