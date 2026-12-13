# Changelog

All notable changes to BlackBoxGate. Numbers are measured by the repo's own
tests/benchmark at each release (see `docs/REPORT.md`).

## [0.9.0] - 2026-12-13

### Added
- HTTP gateway (`blackboxgate/http_gateway.py`, `python -m blackboxgate serve`):
  Streamable-HTTP-style POST /mcp with policy checks before forwarding,
  GET /healthz; blocked calls never reach upstream (integration-tested).
- Incident dashboard (`blackboxgate/dashboard.py`, CLI `dashboard <log>`):
  self-contained HTML from a verified flight-recorder log — counts, blocks
  by rule, escaped timeline.

## [0.8.0] - 2026-12-13

### Added
- Python gateway delegates stateless pre-checks to the Rust engine binary
  (fail-closed on engine errors; BBG-006 still falls through to HITM approval).
- Pluggable vault backends (`VaultBackend` protocol, `FileVault` JSON backend)
  alongside the default env backend.
- Attack suite: 161 scenarios (encoding × channel matrix wave) + 16 benign.

## [0.7.0] - 2026-12-13

### Added
- Rust engine: base64 encoded-canary decoding (incl. encoded fragments across
  calls) and credential broker (BBG-007) in the stateful `Gate`.
- Attack suite expanded to 133 scenarios (encoding × host/tool matrix,
  fragment orders, budget channels) + 16 benign; 100% blocked, 0% false positives.
- `CHANGELOG.md`, version tags (`v0.7.0`).

### Changed
- Python/Go fragment detection now searches decoded variants (base64-split
  canaries reassemble and block); Go broker + zero-width strip parity.

## [0.6.0] - 2026-12-13

- Rust stateful `Gate`: pinning (BBG-004), trajectory (BBG-003), budgets (BBG-008).
- 101-attack suite with boundary benign scenarios (exactly-20 egress, exactly-3 secret reads).

## [0.5.0] - 2026-12-12

- Rust policy engine crate + CLI (stateless core), Go credential broker.
- Zero-width / unicode-escape canary variants; 91-attack suite.

## [0.4.0] - 2026-12-12

- Adaptive evasion defenses: homoglyph/case/separator canary scan,
  fragmented-canary reassembly block (Python + Go).

## [0.3.0] - 2026-12-12

- Go encoded-canary + budget parity; live FORGE MCP probe (72 tools behind the proxy).

## [0.2.0] - 2026-12-12

- Session budgets (BBG-008), HMAC-signed flight recorder + `replay` CLI,
  BBG rule registry, live MCP integration test; 61-attack suite.

## [0.1.0] - 2026-12-12

- MVP: Python gateway (capability tokens, tool pinning, canary credentials,
  trajectory policy), MCP stdio proxy, hash-chained flight recorder,
  CVE-2026-13341-style demo, CI.
