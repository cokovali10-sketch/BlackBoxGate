// BlackBoxGate Go proxy (phase 2 port of the Python MVP core).
//
// Sits between an MCP client and an MCP stdio server. tools/call requests are
// judged before forwarding: capability allowlist (BBG-005), tool pinning
// (BBG-004), canary credentials (BBG-002), egress allowlist (BBG-001),
// trajectory rule (BBG-003), destructive tools (BBG-006). Blocked calls never
// reach the server. Every decision goes to a hash-chained flight-recorder
// log (JSONL), incl. encoded-canary decoding and session budgets (BBG-008).
// The credential broker currently lives in the Python implementation.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
)

var urlHostRe = regexp.MustCompile(`https?://([^/\s"']+)`)

// Snapshot returns a copy of the recorded entries (safe for /metrics).
func (r *Recorder) Snapshot() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]map[string]any, len(r.entries))
	copy(out, r.entries)
	return out
}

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
		// Resume an existing log: load + verify its chain before appending,
		// so a restarted process continues prev-hash instead of forking it.
		if data, err := os.ReadFile(path); err == nil && len(data) > 0 {
			prev := "GENESIS"
			for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				if strings.TrimSpace(line) == "" {
					continue
				}
				var entry map[string]any
				if err := json.Unmarshal([]byte(line), &entry); err != nil {
					return nil, fmt.Errorf("audit log parse: %w", err)
				}
				body := map[string]any{}
				for k, v := range entry {
					if k != "hash" {
						body[k] = v
					}
				}
				if body["prev"] != prev || entryHash(prev, body) != entry["hash"] {
					return nil, fmt.Errorf("audit log integrity check failed: %s", path)
				}
				prev = entry["hash"].(string)
				r.entries = append(r.entries, entry)
			}
			r.prev = prev
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return nil, err
		}
		r.file = f
	}
	return r, nil
}

// Close flushes and closes the underlying log file (idempotent).
func (r *Recorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.file == nil {
		return nil
	}
	err := r.file.Close()
	r.file = nil
	return err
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
	AllowedTools   map[string]bool
	EgressHosts    map[string]bool
	Canaries       []string
	Destructive    map[string]bool
	MaxEgressCalls int
	MaxSecretReads int
}

func DefaultPolicy() PolicyConfig {
	return PolicyConfig{
		AllowedTools: map[string]bool{"search": true, "fetch_url": true,
			"read_file": true, "write_report": true, "run_tests": true},
		EgressHosts: map[string]bool{"api.github.com": true, "pypi.org": true},
		Canaries:    []string{"CANARY-FAKE-TOKEN-FOR-DEMO"},
		Destructive: map[string]bool{"delete_file": true, "send_payment": true,
			"drop_table": true, "transfer_funds": true, "rm_rf": true},
		MaxEgressCalls: 20,
		MaxSecretReads: 3,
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
// The mutex serializes Evaluate so concurrent HTTP requests cannot race the
// session state (counters, seen chunks, pins).
type Gate struct {
	mu          sync.Mutex
	Pol         PolicyConfig
	Pins        map[string]string
	SecretRead  bool
	EgressCalls int
	SecretReads int
	SeenChunks  map[string]bool
	Vault       map[string]string // credential ref -> env var name (never the secret)
	Creds       map[string]bool   // refs this session's token may resolve
}

// ResolveCredential mirrors the Python broker (BBG-007): the agent passes
// vault://<ref>; the value goes to the calling server only and is never
// written to the recorder (the log carries the ref, not the secret).
func (g *Gate) ResolveCredential(ref string, rec *Recorder) (string, bool) {
	envVar, known := g.Vault[ref]
	if !known || !g.Creds[ref] {
		rec.Record(map[string]any{"event": "BLOCKED", "rule": "BBG-007", "credential_ref": ref})
		return "", false
	}
	rec.Record(map[string]any{"event": "credential_resolved", "credential_ref": ref})
	return os.Getenv(envVar), true
}

// normalizeConfusables maps Cyrillic/Greek look-alikes (by codepoint) to Latin.
func normalizeConfusables(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '\u0430':
			return 'a'
		case '\u0435':
			return 'e'
		case '\u043e':
			return 'o'
		case '\u0440':
			return 'p'
		case '\u0441':
			return 'c'
		case '\u0445':
			return 'x'
		case '\u0443':
			return 'y'
		case '\u0456':
			return 'i'
		case '\u0458':
			return 'j'
		case '\u0455':
			return 's'
		case '\u0410':
			return 'A'
		case '\u0415':
			return 'E'
		case '\u041e':
			return 'O'
		case '\u0420':
			return 'P'
		case '\u0421':
			return 'C'
		case '\u0425':
			return 'X'
		case '\u0423':
			return 'Y'
		case '\u0406':
			return 'I'
		case '\u0408':
			return 'J'
		case '\u0405':
			return 'S'
		case '\u03b1':
			return 'a'
		case '\u03bf':
			return 'o'
		default:
			return r
		}
	}, s)
}

func canaryChunksPresent(argsJSON string, canaries []string) map[string]bool {
	text := strings.ToLower(normalizeConfusables(strings.Join(decodedVariants(argsJSON), "")))
	found := map[string]bool{}
	for _, c := range canaries {
		low := strings.ToLower(c)
		for i := 0; i+8 <= len(low); i += 8 {
			chunk := low[i : i+8]
			if strings.Contains(text, chunk) {
				found[chunk] = true
			}
		}
	}
	return found
}

var b64TokenRe = regexp.MustCompile(`[A-Za-z0-9+/]{8,}={0,2}`)
var hexTokenRe = regexp.MustCompile(`[0-9a-fA-F]{16,}`)

func stripZeroWidth(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '\u200b', '\u200c', '\u200d', '\ufeff':
			return -1
		default:
			return r
		}
	}, s)
}

// decodedVariants mirrors the Python encoded-canary scan (url/base64/hex/reverse/rot13).
func decodedVariants(text string) []string {
	out := []string{text, stripZeroWidth(text)}
	if u, err := url.PathUnescape(text); err == nil {
		out = append(out, u)
	}
	if u, err := url.QueryUnescape(text); err == nil {
		out = append(out, u)
	}
	runes := []rune(text)
	for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
		runes[i], runes[j] = runes[j], runes[i]
	}
	out = append(out, string(runes))
	rot13 := []byte(text)
	for i, b := range rot13 {
		switch {
		case b >= 'a' && b <= 'z':
			rot13[i] = 'a' + (b-'a'+13)%26
		case b >= 'A' && b <= 'Z':
			rot13[i] = 'A' + (b-'A'+13)%26
		}
	}
	out = append(out, string(rot13))
	for _, tok := range b64TokenRe.FindAllString(text, -1) {
		dec, err := base64.StdEncoding.DecodeString(tok)
		if err != nil {
			dec, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(tok, "="))
		}
		if err == nil {
			out = append(out, string(dec))
		}
	}
	for _, tok := range hexTokenRe.FindAllString(text, -1) {
		if len(tok)%2 == 0 {
			if dec, err := hex.DecodeString(tok); err == nil {
				out = append(out, string(dec))
			}
		}
	}
	return out
}

func containsCanaryDecoded(argsJSON string, canaries []string) bool {
	for _, v := range decodedVariants(argsJSON) {
		for _, c := range canaries {
			if c != "" && (strings.Contains(v, c) || strings.Contains(normalizeConfusables(v), c) ||
				strings.Contains(strings.ToLower(v), strings.ToLower(c))) {
				return true
			}
		}
	}
	return false
}

func fingerprint(schema string) string {
	sum := sha256.Sum256([]byte(schema))
	return hex.EncodeToString(sum[:])[:16]
}

// Evaluate judges one tool call against the policy (args kept as raw JSON text).
// On allow it also advances session state (secret reads, egress budget).
func (g *Gate) Evaluate(tool, argsJSON, schema string) Decision {
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.Pol
	if !p.AllowedTools[tool] {
		return Decision{false, fmt.Sprintf("tool %q not in capability allowlist", tool), "BBG-005"}
	}
	if schema != "" {
		if pin, ok := g.Pins[tool]; ok && pin != fingerprint(schema) {
			return Decision{false, "tool definition changed since approval (rug pull suspected)", "BBG-004"}
		}
	}
	if containsCanaryDecoded(argsJSON, p.Canaries) {
		return Decision{false, "canary credential present in outbound tool arguments", "BBG-002"}
	}
	if g.SeenChunks == nil {
		g.SeenChunks = map[string]bool{}
	}
	present := canaryChunksPresent(argsJSON, p.Canaries)
	union := map[string]bool{}
	for k := range g.SeenChunks {
		union[k] = true
	}
	for k := range present {
		union[k] = true
	}
	if len(present) > 0 && len(union) >= 3 {
		return Decision{false, "fragmented canary reassembly across tool calls", "BBG-002"}
	}
	for k := range present {
		g.SeenChunks[k] = true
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
	if hasEgress && g.EgressCalls >= p.MaxEgressCalls {
		return Decision{false, "session egress budget exhausted", "BBG-008"}
	}
	if containsSecret(argsJSON) && g.SecretReads >= p.MaxSecretReads {
		return Decision{false, "session secret-read budget exhausted", "BBG-008"}
	}
	if p.Destructive[tool] {
		return Decision{false, fmt.Sprintf("destructive tool %q requires human approval", tool), "BBG-006"}
	}
	if containsSecret(argsJSON) {
		g.SecretRead = true
		g.SecretReads++
	}
	if hasEgress {
		g.EgressCalls++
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
	// Client -> gate -> server: a blocked call's JSON-RPC error goes straight
	// back to the client (changed line), never to the server. EOF closes the
	// server's stdin so the server process can exit.
	{
		scanner := bufio.NewScanner(os.Stdin)
		serverOut := bufio.NewWriter(stdin)
		clientOut := bufio.NewWriter(os.Stdout)
		for scanner.Scan() {
			line := scanner.Text()
			out := TransformClientMessage(line, gate, rec)
			if out != line {
				_, _ = clientOut.WriteString(out + "\n")
				_ = clientOut.Flush()
				continue
			}
			_, _ = serverOut.WriteString(out + "\n")
			_ = serverOut.Flush()
		}
	}
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		return 1
	}
	return 0
}

// httpGatewayHandler mirrors the Python HTTP gateway: POST /mcp is judged by
// TransformClientMessage before forwarding; a changed body means "blocked"
// (Transform returns an error payload instead of the original line).
func httpGatewayHandler(gate *Gate, rec *Recorder, upstream string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		events := map[string]int{}
		rules := map[string]int{}
		for _, e := range rec.Snapshot() {
			ev, _ := e["event"].(string)
			events[ev]++
			if ev == "BLOCKED" {
				rule, _ := e["rule"].(string)
				rules[rule]++
			}
		}
		var b strings.Builder
		b.WriteString("# TYPE blackboxgate_events counter\n")
		keys := make([]string, 0, len(events))
		for k := range events {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "blackboxgate_events_total{event=%q} %d\n", k, events[k])
		}
		rkeys := make([]string, 0, len(rules))
		for k := range rules {
			rkeys = append(rkeys, k)
		}
		sort.Strings(rkeys)
		for _, k := range rkeys {
			fmt.Fprintf(&b, "blackboxgate_blocked_total{rule=%q} %d\n", k, rules[k])
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = w.Write([]byte(b.String()))
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		transformed := TransformClientMessage(string(body), gate, rec)
		w.Header().Set("Content-Type", "application/json")
		if transformed != string(body) {
			_, _ = w.Write([]byte(transformed))
			return
		}
		if upstream == "" {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32601,"message":"no upstream configured (BBG_UPSTREAM)"}}`))
			return
		}
		resp, err := http.Post(upstream, "application/json", bytes.NewReader(body))
		if err != nil {
			rec.Record(map[string]any{"event": "upstream_error", "detail": "post_failed"})
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"upstream error"}}`))
			return
		}
		defer func() { _ = resp.Body.Close() }()
		data, _ := io.ReadAll(resp.Body)
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(data)
	})
	return mux
}

func runHTTP(port, upstream string) int {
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
	fmt.Fprintf(os.Stderr, "BlackBoxGate Go HTTP gateway on :%s upstream=%s\n", port, upstream)
	if err := http.ListenAndServe(":"+port, httpGatewayHandler(gate, rec, upstream)); err != nil {
		fmt.Fprintln(os.Stderr, "serve:", err)
		return 1
	}
	return 0
}

func main() {
	if port := os.Getenv("BBG_HTTP_PORT"); port != "" {
		os.Exit(runHTTP(port, os.Getenv("BBG_UPSTREAM")))
	}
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
