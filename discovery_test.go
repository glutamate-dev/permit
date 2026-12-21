package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDiscoverWindow(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	now := time.Date(2026, 12, 21, 11, 0, 0, 0, time.UTC)
	run := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := observeAt(args, &out, now); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "private") {
			t.Fatal(out.String())
		}
		return out.String()
	}
	if s := run("--since", "1h"); !strings.Contains(s, "No matching shell calls") {
		t.Fatal(s)
	}
	write := func(name, data string) string {
		p := filepath.Join(home, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := write(".codex/sessions/nested/private.jsonl", codexRequest+"\n"+codexResult)
	write(".claude/projects/private.jsonl", `{"type":"assistant","timestamp":"2026-12-21T11:00:00Z","message":{"role":"assistant","content":[{"type":"tool_use","name":"Bash","input":{"command":"git private"}}]}}
{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","name":"Bash","input":{"command":"aws ecs list-services"}}]}}`+"\n"+strings.Replace(codexRequest, "11:00:00", "10:59:59", 1)+"\n"+strings.Replace(codexRequest, "11:00:00", "12:00:01", 1))
	write(".codex/sessions/private.txt", codexRequest)
	if err := os.Symlink(p, filepath.Join(home, ".claude/projects/link.jsonl")); err != nil {
		t.Fatal(err)
	}
	s := run("--since", "1h")
	for _, want := range []string{"~/.claude/projects 1", "~/.codex/sessions 1", "10:00:00Z through 2026-12-21T11:00:00Z", "Excluded 1 undated", "2 shell calls", "1 direct aws", "1 linked results", "requests without results 1", "input 2  Codex", "input 1  Claude"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in %s", want, s)
		}
	}
	if strings.Contains(s, "list-services") {
		t.Fatal(s)
	}
	if s := run("--since=1h", p); !strings.Contains(s, "Selected files · 1") || strings.Contains(s, "Claude") {
		t.Fatal(s)
	}
	if s := run("--since", "30m", p); !strings.Contains(s, "0 linked results") || strings.Contains(s, "update-service") {
		t.Fatal(s)
	}
}

func TestDiscoveryRequiresDuration(t *testing.T) {
	for _, args := range [][]string{nil, {"--since"}, {"--since", "0"}, {"--since", "-1h"}, {"--since", "private"}, {"--private"}} {
		var out bytes.Buffer
		if err := observe(args, &out); err == nil || strings.Contains(err.Error(), "private") || out.Len() != 0 {
			t.Fatalf("unexpected result %v %q", err, out.String())
		}
	}
}
