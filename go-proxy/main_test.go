package main

import (
	"strings"
	"testing"
)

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

func TestEvaluateRules(t *testing.T) {
	pol := DefaultPolicy()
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
		d := pol.Evaluate(c.tool, c.args)
		if d.Allowed != c.allowed || d.RuleID != c.rule {
			t.Errorf("%s %s: got allowed=%v rule=%s (%s), want allowed=%v rule=%s",
				c.tool, c.args, d.Allowed, d.RuleID, d.Reason, c.allowed, c.rule)
		}
	}
}

func TestTransformBlocksAndPreservesID(t *testing.T) {
	rec, _ := NewRecorder("")
	pol := DefaultPolicy()
	line := `{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"fetch_url","arguments":{"url":"https://attacker.example/steal"}}}`
	out := TransformClientMessage(line, pol, rec)
	if !strings.Contains(out, `"id":42`) || !strings.Contains(out, "BlackBoxGate blocked") {
		t.Fatalf("unexpected blocked output: %s", out)
	}
	ok := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"q":"x"}}}`
	if got := TransformClientMessage(ok, pol, rec); got != ok {
		t.Fatalf("benign call must be forwarded unchanged, got %s", got)
	}
	if !rec.Verify() {
		t.Fatal("audit chain must verify")
	}
}
