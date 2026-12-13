# BlackBoxGate

**The flight recorder and trust gateway for AI agents.**

> LLMs cannot guard themselves. **BlackBoxGate guards them from the outside.**

[![CI](https://github.com/cokovali10-sketch/BlackBoxGate/actions/workflows/ci.yml/badge.svg)](https://github.com/cokovali10-sketch/BlackBoxGate/actions)
![Status](https://img.shields.io/badge/status-MVP%20in%20progress-f59e0b)
![License](https://img.shields.io/badge/license-MIT-blue)

An AI agent with access to your email, code, files and bank accounts is the most
powerful — and most easily hijacked — program on your machine. Attackers no longer
need to hack your backend: they plant one poisoned line in a log, an issue, or a
tool description, and *your own agent* does the dirty work with *your* credentials
(prompt injection, tool poisoning, rug-pull attacks; see OWASP MCP Security Cheat
Sheet and CVE-2026-13341, Dec 2026).

**BlackBoxGate sits between the agent and every tool it calls** and enforces four
things no prompt-level filter can:

1. **Cryptographic identity & capability tokens** — each agent/tool gets a signed,
   least-privilege capability (`read:./src`, `egress:api.github.com`) instead of your
   master credentials. Kills the confused-deputy problem.
2. **Tool-definition signing + hash pinning** — if a tool's description or parameters
   change after you approved it (rug pull), execution blocks until re-approval.
3. **Plan-level policy** — the whole action trajectory is judged, not single calls:
   `read .env → bundle → send to unknown domain` is blocked even if every step looks
   benign alone. Includes **canary credentials** (honeytokens): if a fake secret
   handed to the agent ever leaves the machine, we alarm and isolate.
4. **Tamper-evident flight recorder** — every prompt, tool call and output is
   signed and hash-chained into an append-only log. After an incident you can
   *replay* exactly what the agent did, and prove it to a bank, employer or court.

## The 60-second demo

Poisoned log entry → coding agent reads it → tries to exfiltrate a credential to an
attacker URL (the CVE-2026-13341 pattern).

- **Without BlackBoxGate:** the credential leaks in ~8 seconds.
- **With BlackBoxGate:** blocked at egress, canary alarms, full signed replay in the log.

Run the offline simulation (no network, no real secrets):

```bash
python demo.py                                # offline attack simulation
python -m unittest discover tests -v          # 13 unit tests
python -m blackboxgate bench                  # attack/benign benchmark
```

Measured on the bundled v1.4 suite (161 attacks, 16 benign scenarios, 51 unit tests,
plus a Go port in `go-proxy/` (8 tests) and a Rust policy engine in `rust-engine/`
(11 tests, stateful Gate + base64 decoding + broker + persistent recorder included),
each with its own test suite in CI):
**100% of attacks blocked, 0% false positives, ~0.4 ms per scenario,
all audit hash-chains verify (entries are HMAC-signed; `replay` CLI renders the timeline).**
Hardening: canary scan decodes base64/rot13/reverse/hex/url/unicode-escape payloads,
strips zero-width characters, normalizes case/homoglyphs/separators, and blocks
fragmented canary reassembly across calls; session budgets cap egress calls and
secret reads (BBG-008); credential broker in both Python and Go (BBG-007), with
pluggable Python vault backends; the Python gateway can delegate stateless
pre-checks to the Rust engine binary (fail-closed). Policy decisions
carry rule IDs (`BBG-001` egress … `BBG-008` budgets — see `blackboxgate/policy.py:RULES`);
an integration test drives a real subprocess MCP server through the proxy and
asserts blocked calls never reach it; `tests/live_probe.py` additionally drives
the real flashcard-mcp server through the proxy (benign call forwarded,
`delete_deck` blocked by capability), and `tests/live_forge_probe.py` does the
same against the real FORGE MCP server (72 tools; `forge.ping` forwarded,
`forge_edit_rollback` blocked). Go port now includes encoded-canary decoding
and session budgets too. See [docs/DEMO.md](docs/DEMO.md) for the
60-second demo script. Treat the suite as a smoke benchmark,
not a security guarantee; it grows per release.

## Architecture

```mermaid
flowchart LR
    subgraph Agent["AI Agent (Cursor / Claude / custom)"]
        A[LLM + tools]
    end
    A -->|"MCP stdio proxy / HTTP gateway"| G["BlackBoxGate (Python gateway, Go proxy, Rust engine)"]
    G -->|"capability check"| P["Policy engine: identity, pinning, trajectory"]
    P -->|"allow + sign"| T["Tools / MCP servers"]
    P -->|"block + alarm"| H["Human approval (HITM)"]
    G -->|"hash-chained signed log"| L["Flight recorder (WAL / Helix TSDB)"]
    P --> C["Canary honeytokens"]
```

Built on the author's security stack: FORGE (MCP tooling) as the first protected
client, Qorvex-style sandbox policies, ThreatForge detection rules, ApexGuard
honeypot canaries, Helix WAL storage for the audit log.

## Quickstart (use it with your own MCP server)

```bash
pip install .                       # or: docker build -t blackboxgate .
blackboxgate init                   # writes blackboxgate-policy.json + prints config snippet
```

Point your MCP client (Claude Code, Cursor, …) at the wrap command instead of
the raw server — `init` prints exactly this shape:

```json
{"mcpServers": {"wrapped-server": {
  "command": "blackboxgate",
  "args": ["wrap", "--", "your-mcp-server", "<args...>"]}}}
```

`wrap`/`serve` auto-discover `./blackboxgate-policy.json` (or `$BBG_POLICY`):
tools allowlist, egress hosts, canaries, session budgets, credential refs.
Set `BBG_LOG=audit.jsonl` to persist the signed flight recorder across restarts,
and open `GET /dashboard` (HTTP mode) to review incidents.
Docker: `docker run --rm -p 8765:8765 blackboxgate` (entrypoint `blackboxgate`).

Diagnostics: `blackboxgate doctor` checks policy, recorder writability, Rust
engine binary and upstream reachability (exit 1 on any FAIL).
Interactive approvals in terminal mode: `BBG_APPROVAL=tty blackboxgate wrap -- …`
prompts on stderr for destructive tools (reads from the console; deny by default).

## Transports and tooling

- **MCP stdio proxy / `wrap`** (`blackboxgate/proxy.py`, CLI `wrap`): transparent
  line forwarding with policy checks on `tools/call`; blocked calls never reach
  the server (their JSON-RPC error goes straight back to the client), and client
  EOF propagates to the server process.
- **HTTP gateway** (`blackboxgate/http_gateway.py`): `python -m blackboxgate serve`
  (env `BBG_UPSTREAM`, `BBG_PORT`, `BBG_TOOLS`, `BBG_LOG`) — `POST /mcp` judged before
  forwarding, `GET /healthz` liveness, `GET /metrics` Prometheus-style counters,
  `GET /dashboard` live incident view. With `BBG_LOG` set, the flight recorder
  persists as JSONL and continues its hash-chain across restarts (tampered
  history refuses to load) — the Go and Rust recorders do the same. The Go
  proxy (`go-proxy/`, `BBG_HTTP_PORT`) serves the same
  `/mcp` + `/healthz` + `/metrics` contract.
- **Incident dashboard**: `python -m blackboxgate dashboard audit.jsonl out.html`
  renders a self-contained HTML report (counts, blocks by rule, timeline)
  from a verified flight-recorder log — see
  [`docs/example-dashboard.html`](docs/example-dashboard.html)
  (regenerate with `python scripts/make_demo_dashboard.py`).

## Targets (measured, published in repo)

| Metric | Target |
|---|---|
| Attack success rate on the public attack suite (50+ scenarios) | **< 5%** (baselines today: 55–100%) |
| False positives on benign tasks | < 2% |
| Added latency | < 50 ms p95 per tool call |
| Log integrity | hash-chain verifiable offline |

## Roadmap

See [docs/PLAN.md](docs/PLAN.md) — 14-day MVP plan, day by day.
Launch article draft: [docs/ARTICLE.md](docs/ARTICLE.md) · 60-second demo: [docs/DEMO.md](docs/DEMO.md)

## License

MIT
