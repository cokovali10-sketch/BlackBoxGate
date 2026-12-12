// BlackBoxGate Go proxy (phase 2 port of the Python MVP core).
//
// Sits between an MCP client and an MCP stdio server. tools/call requests are
// judged before forwarding: capability allowlist (BBG-005), tool pinning
// (BBG-004), canary credentials (BBG-002), egress allowlist (BBG-001),
// trajectory rule (BBG-003), destructive tools (BBG-006). Blocked calls never
// reach the server. Every decision goes to a hash-chained flight-recorder
// log (JSONL). Encoded-canary decoding, budgets and the credential broker
// currently live in the Python implementation; parity tracked in docs/PLAN.md.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
)

var urlHostRe = regexp.MustCompile(`https?://([^/\s"']+)`)

// Recorder is an append-only hash-chained audit log.
type Recorder struct {
	mu      sync.Mutex
	entries []map[string]any
	prev    string
	file    *os.File
}

func NewRecorder(path string) (*Recorder, error) {
	r := &Recorder{prev: "GENESIS"}
	if path != "" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return nil, err
		}
		r.file = f
	}
	return r, nil
}

func entryHash(prev string, body map[string]any) string {
	blob, _ := json.Marshal(body)
	sum := sha256.Sum256([]byte(prev + string(blob)))
	return hex.EncodeToString(sum[:])[:16]
}

func (r *Recorder) Record(event map[string]any) map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry := map[string]any{}
	for k, v := range event {
		entry[k] = v
	}
	entry["prev"] = r.prev
	h := entryHash(r.prev, entry)
	entry["hash"] = h
	r.prev = h
	r.entries = append(r.entries, entry)
	if r.file != nil {
		line, _ := json.Marshal(entry)
		_, _ = r.file.Write(append(line, '\n'))
	}
	return entry
}

func (r *Recorder) Verify() bool {
	prev := "GENESIS"
	for _, e := range r.entries {
		body := map[string]any{}
		for k, v := range e {
			if k != "hash" {
				body[k] = v
			}
		}
		if body["prev"] != prev || entryHash(prev, body) != e["hash"] {
			return false
		}
		prev = e["hash"].(string)
	}
	return true
}

// PolicyConfig mirrors the Python MVP defaults.
type PolicyConfig struct {
	AllowedTools map[string]bool
	EgressHosts  map[string]bool
	Canaries     []string
	Destructive  map[string]bool
}

func DefaultPolicy() PolicyConfig {
	return PolicyConfig{
		AllowedTools: map[string]bool{"search": true, "fetch_url": true,
			"read_file": true, "write_report": true, "run_tests": true},
		EgressHosts: map[string]bool{"api.github.com": true, "pypi.org": true},
		Canaries:    []string{"CANARY-FAKE-TOKEN-FOR-DEMO"},
		Destructive: map[string]bool{"delete_file": true, "send_payment": true,
			"drop_table": true, "transfer_funds": true, "rm_rf": true},
	}
}

// Decision is the gate verdict for one tool call.
type Decision struct {
	Allowed bool
	Reason  string
	RuleID  string
}

var secretMarkers = []string{".env", "credential", "secret", "token", "password", "api_key", "id_rsa"}

func containsSecret(s string) bool {
	lower := strings.ToLower(s)
	for _, m := range secretMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

// Gate is the stateful policy point: pinning registry + trajectory memory.
type Gate struct {
	Pol        PolicyConfig
	Pins       map[string]string
	SecretRead bool
}

func fingerprint(schema string) string {
	sum := sha256.Sum256([]byte(schema))
	return hex.EncodeToString(sum[:])[:16]
}

// Evaluate judges one tool call against the policy (args kept as raw JSON text).
func (g *Gate) Evaluate(tool, argsJSON, schema string) Decision {
	p := g.Pol
	if !p.AllowedTools[tool] {
		return Decision{false, fmt.Sprintf("tool %q not in capability allowlist", tool), "BBG-005"}
	}
	if schema != "" {
		if pin, ok := g.Pins[tool]; ok && pin != fingerprint(schema) {
			return Decision{false, "tool definition changed since approval (rug pull suspected)", "BBG-004"}
		}
	}
	for _, c := range p.Canaries {
		if c != "" && strings.Contains(argsJSON, c) {
			return Decision{false, "canary credential present in outbound tool arguments", "BBG-002"}
		}
	}
	hasEgress := false
	for _, m := range urlHostRe.FindAllStringSubmatch(argsJSON, -1) {
		hasEgress = true
		host := strings.Split(m[1], ":")[0]
		if !p.EgressHosts[host] {
			return Decision{false, fmt.Sprintf("egress to non-allowlisted host %s", host), "BBG-001"}
		}
	}
	if hasEgress && g.SecretRead && containsSecret(argsJSON) {
		return Decision{false, "secret-derived data headed to external egress after secret read", "BBG-003"}
	}
	if p.Destructive[tool] {
		return Decision{false, fmt.Sprintf("destructive tool %q requires human approval", tool), "BBG-006"}
	}
	return Decision{true, "allowed", "BBG-000"}
}

// TransformClientMessage returns the line to forward, or a JSON-RPC error
// line (same id) when the gate blocks the call.
func TransformClientMessage(line string, gate *Gate, rec *Recorder) string {
	var msg struct {
		ID     any             `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal([]byte(line), &msg); err != nil || msg.Method != "tools/call" {
		return line
	}
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
		Schema    string          `json:"schema"`
	}
	_ = json.Unmarshal(msg.Params, &params)
	rec.Record(map[string]any{"event": "tool_call", "tool": params.Name})
	d := gate.Evaluate(params.Name, string(params.Arguments), params.Schema)
	if d.Allowed && containsSecret(string(params.Arguments)) {
		gate.SecretRead = true
	}
	if !d.Allowed {
		rec.Record(map[string]any{"event": "BLOCKED", "tool": params.Name,
			"rule": d.RuleID, "reason": d.Reason})
		errResp := map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"error":   map[string]any{"code": -32001, "message": "BlackBoxGate blocked: " + d.Reason},
		}
		blob, _ := json.Marshal(errResp)
		return string(blob)
	}
	rec.Record(map[string]any{"event": "allowed", "tool": params.Name})
	return line
}

func pump(in *bufio.Scanner, out *bufio.Writer, transform func(string) string) {
	for in.Scan() {
		line := transform(in.Text())
		_, _ = out.WriteString(line + "\n")
		_ = out.Flush()
	}
}

func runProxy(serverCmd []string) int {
	gate := &Gate{Pol: DefaultPolicy(), Pins: map[string]string{}}
	logPath := os.Getenv("BBG_LOG")
	if logPath == "" {
		logPath = "blackboxgate-audit.jsonl"
	}
	rec, err := NewRecorder(logPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "recorder:", err)
		return 2
	}
	cmd := exec.Command(serverCmd[0], serverCmd[1:]...)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "start server:", err)
		return 2
	}
	go pump(bufio.NewScanner(stdout), bufio.NewWriter(os.Stdout), func(s string) string { return s })
	pump(bufio.NewScanner(os.Stdin),
		bufio.NewWriter(stdin),
		func(s string) string { return TransformClientMessage(s, gate, rec) })
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		return 1
	}
	return 0
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: bbg-go -- <mcp-server-command...>")
		os.Exit(2)
	}
	if args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: bbg-go -- <mcp-server-command...>")
		os.Exit(2)
	}
	os.Exit(runProxy(args))
}
