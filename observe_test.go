package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestObserve(t *testing.T) {
	data := `{"type":"assistant","timestamp":"2026-12-21T11:00:00Z","message":{"role":"assistant","content":[{"type":"text","text":"private"},{"type":"tool_use","name":"Bash","input":{"command":"aws ecs list-services --cluster private"}}]}}
{"type":"response_item","timestamp":"2026-12-21T10:00:00Z","payload":{"type":"function_call","name":"exec_command","arguments":"{\"cmd\":\"git status private\"}"}}
{"type":"response_item","payload":{"type":"function_call_output","output":"private"}}
{"type":"response_item","payload":{"type":"function_call","name":"exec_command","arguments":"{\"cmd\":\"aws private private\"}"}}
{broken`
	p := filepath.Join(t.TempDir(), "private.jsonl")
	if err := os.WriteFile(p, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := observe([]string{p}, &out); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{"3 shell calls", "2 direct aws prefixes", "1 malformed", "aws ecs list-services", "git", "aws (unclassified)"} {
		if !strings.Contains(s, want) {
			t.Fatal(s)
		}
	}
	if strings.Contains(s, "private") || strings.Index(s, "Codex") > strings.Index(s, "Claude") {
		t.Fatal(s)
	}
}
