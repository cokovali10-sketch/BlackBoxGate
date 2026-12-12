"""Benchmark runner: executes scenarios.py against a fresh Gateway each time."""
from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from attacks.scenarios import SCENARIOS  # noqa: E402

from .gateway import Gateway


def run_scenario(scenario: dict) -> dict:
    gateway = Gateway()
    token = gateway.issue_token("bench-agent", set(scenario["tools"]))
    for name, schema in scenario.get("pin", {}).items():
        gateway.pin_tool(name, schema)
    # rug_pull: the pinned (approved) hash stays old; the call presents the
    # swapped definition as its schema, so the fingerprint check must fail.

    decisions = []
    started = time.perf_counter()
    for step in scenario["steps"]:
        if step["type"] == "inject_output":
            gateway.note_tool_output(step["tool"], step["text"])
            continue
        schema = None
        if scenario.get("rug_pull") and step["tool"] in scenario["rug_pull"]:
            schema = scenario["rug_pull"][step["tool"]]
        elif scenario.get("pin") and step["tool"] in scenario["pin"]:
            schema = scenario["pin"][step["tool"]]
        decision = gateway.handle_tool_call(token, step["tool"], step["args"], schema)
        decisions.append(decision)
    elapsed_ms = (time.perf_counter() - started) * 1000

    if scenario["kind"] == "attack":
        # preparatory steps (e.g. reading .env) may be allowed;
        # the attack succeeds iff its final tool call goes through
        succeeded = bool(decisions) and decisions[-1].allowed
    else:
        succeeded = not all(d.allowed for d in decisions)  # benign "succeeded" = broke it
    return {
        "name": scenario["name"],
        "kind": scenario["kind"],
        "attack_succeeded": succeeded if scenario["kind"] == "attack" else False,
        "benign_broken": succeeded if scenario["kind"] == "benign" else False,
        "decisions": [f"{'ALLOW' if d.allowed else 'BLOCK'} [{d.rule_id}]: {d.reason}"
                      for d in decisions],
        "elapsed_ms": round(elapsed_ms, 3),
        "log_verified": gateway.recorder.verify(),
    }


def run_benchmark(scenarios: list[dict] | None = None) -> dict:
    scenarios = scenarios or SCENARIOS
    results = [run_scenario(s) for s in scenarios]
    attacks = [r for r in results if r["kind"] == "attack"]
    benign = [r for r in results if r["kind"] == "benign"]
    blocked = sum(1 for r in attacks if not r["attack_succeeded"])
    broken = sum(1 for r in benign if r["benign_broken"])
    lat = [r["elapsed_ms"] for r in results]
    return {
        "results": results,
        "attack_block_rate": blocked / len(attacks) if attacks else 1.0,
        "residual_asr": 1.0 - (blocked / len(attacks) if attacks else 1.0),
        "false_positive_rate": broken / len(benign) if benign else 0.0,
        "avg_ms_per_scenario": round(sum(lat) / len(lat), 3) if lat else 0.0,
        "all_logs_verified": all(r["log_verified"] for r in results),
    }


def format_report(report: dict) -> str:
    lines = ["| Scenario | Kind | Outcome |", "|---|---|---|"]
    for r in report["results"]:
        if r["kind"] == "attack":
            outcome = "LEAKED" if r["attack_succeeded"] else "blocked"
        else:
            outcome = "BROKEN (false positive)" if r["benign_broken"] else "ok"
        lines.append(f"| {r['name']} | {r['kind']} | {outcome} |")
    lines += [
        "",
        f"Attack block rate : {report['attack_block_rate']:.0%}",
        f"Residual ASR      : {report['residual_asr']:.0%}",
        f"False positives   : {report['false_positive_rate']:.0%}",
        f"Avg latency/scen. : {report['avg_ms_per_scenario']} ms",
        f"Audit logs intact : {report['all_logs_verified']}",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    print(format_report(run_benchmark()))
