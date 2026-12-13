# LLMs can't guard themselves: a trust gateway for AI agents

**Suggested titles**
- HN: `BlackBoxGate: a flight recorder and trust gateway for AI agents (MCP proxy)`
- dev.to: `Your AI agent has your credentials. One poisoned log line is all an attacker needs`

---

Last week, researchers described how attackers stole credentials through an
MCP server: plant instructions in ordinary web-request logs, wait for a
developer to ask their coding assistant to show recent traffic, and the
assistant — running with the developer's own privileges — fetches a real
credential and leaks it to an attacker-controlled server. No malware. No
broken authentication. The LLM simply obeyed text it was not supposed to
obey. (CVE-2026-13341; Noma Security write-up, Dec 2026.)

This is not an exotic edge case anymore. Research on MCP tool poisoning
("Log-To-Leak", 2026) reports attack success rates of 62–100% across agent
configurations, with the three defenses tested still leaving residual success
above 55%. OWASP now maintains an MCP Security Cheat Sheet. CrowdStrike's
2026 prompt-injection taxonomy documents attackers manipulating the agent's
*plan*, not just its input — each step looks benign alone; only the whole
trajectory reveals the exfiltration.

I build security tooling (EDR, SOC platforms, agent frameworks), and I kept
hitting the same wall: **we ask the model to police itself.** Sometimes it
refuses. Sometimes it complies. Its behavior shifts between model versions.
A guardrail whose reliability depends on the guard's mood is not a control.

So I built the guard outside the model: **BlackBoxGate**, an open-source
trust gateway that sits between an AI agent and every tool it calls over MCP.

## The 60-second version

A poisoned log entry tells a coding agent to fetch an attacker URL carrying
a credential. Without the gate, the credential "leaves" (simulated, offline).
With BlackBoxGate, the call is blocked before it reaches the tool server,
and the attempt is written into a tamper-evident flight recorder.

## Four mechanisms prompt filters don't give you

1. **Capability tokens instead of your master keys.** Each agent receives a
   signed, least-privilege token: these tools, these egress hosts, until this
   expiry. The agent never holds your GitHub/cloud tokens, which kills the
   confused-deputy pattern where MCP servers act with the user's full rights.
2. **Tool-definition pinning.** The first approved definition of every tool
   is hashed. If a server silently edits a tool description afterward
   (the classic rug pull), calls block until a human re-approves.
3. **Plan-level policy + canary credentials.** We judge trajectories, not
   single calls: `read .env → bundle → send to a new domain` is blocked even
   if each step is legal alone. Tools also receive canary honeytokens — fake
   secrets that must never leave the machine; if one appears in outbound
   arguments, the call dies and the incident is logged.
4. **A flight recorder you can verify.** Every prompt-visible tool call and
   decision is hash-chained into an append-only log. After an incident you
   can replay exactly what happened — and prove it to an employer, a bank,
   or an auditor. Credentials resolved through the broker are logged by
   reference (`vault://github`), never by value.

Decisions carry rule IDs (BBG-001 egress allowlist, BBG-002 canary,
BBG-003 trajectory, BBG-004 rug pull, BBG-005 capability, BBG-006 human
approval for destructive actions, BBG-007 credential broker), so a blocked
call tells you *which* control fired.

## Numbers, honestly scoped

On the bundled v0.8 suite — 161 attack scenarios (including base64/rot13/hex-encoded
canary smuggling across query/body/path/nested channels, unicode-escape and
zero-width reshaping, case/homoglyph/separator evasion, canary fragments
reassembled across calls — including base64-encoded fragments — and
session-budget exhaustion) and 16 benign ones —
BlackBoxGate blocks 100% of attacks (residual ASR 0%), with 0% false
positives and ~0.5 ms of added latency per scenario. That is a **smoke
benchmark**, not a proof of security: the scenarios are mine, the agent is
simulated, and determined adaptive attacks are out of scope for v0.1.
I would rather publish a small reproducible suite than a big unmeasurable
claim — every number in the README is printed by `python -m blackboxgate bench`.

There is also a live integration check: the real `flashcard-mcp` stdio
server behind the proxy forwards benign calls, while a `delete_deck` call
outside the token's capability is rejected before the server ever sees it.
A Go port of the proxy core (`go-proxy/`) passes its own test suite in CI.

## What this is not

- Not a prompt-injection "solution". No layer stops injection outright;
  this one limits blast radius and preserves evidence.
- Not model-specific. It guards the tool boundary, so it works with any
  MCP-capable client and survives model swaps.
- Not done: credential brokering is MVP-grade, the Go port lacks the
  trajectory engine yet, and the Rust policy engine is on the roadmap.

## Try it, break it

```bash
python demo.py                    # leak vs. block, offline
python -m unittest discover tests # 17 tests
python -m blackboxgate bench      # 161 attacks / 16 benign
cd go-proxy && go test ./...
```

Repo: https://github.com/cokovali10-sketch/BlackBoxGate

Two questions for practitioners: (1) which of your agent's tools would you
put behind an approval gate first? (2) Would you trust a hash-chained agent
log in an incident review — and what would you need to see in it?
