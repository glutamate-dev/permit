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

func reportFor(t *testing.T, inputs ...string) string {
	t.Helper()
	var paths []string
	for _, data := range inputs {
		p := filepath.Join(t.TempDir(), "private\x1b[31m.jsonl")
		if err := os.WriteFile(p, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	var out bytes.Buffer
	if err := observe(paths, &out); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if strings.Contains(s, "private") || strings.ContainsAny(s, "\x1b\r\a") {
		t.Fatalf("unsafe output %q", s)
	}
	return s
}

const codexRequest = `{"type":"response_item","timestamp":"2026-12-21T11:00:00+01:00","payload":{"type":"function_call","name":"exec_command","call_id":"private\u001b","arguments":"{\"cmd\":\"aws ecs update-service --service private\\u001b[31m\"}"}}`
const codexResult = `{"type":"response_item","payload":{"type":"function_call_output","call_id":"private\u001b","output":"private\u0007\r\u001b[2J"}}`

func TestReportAcrossInputs(t *testing.T) {
	claude := `{"type":"assistant","timestamp":"2026-12-21T10:01:00Z","message":{"role":"assistant","content":[{"type":"tool_use","id":"private\u001b","name":"Bash","input":{"command":"aws ecs update-service private"}}]}}
{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"private\u001b","is_error":true,"content":"private\u001b"}]}}
{"type":"event_msg","payload":{"type":"private"}}
{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","name":"Bash","input":{"command":"private"}}]}}
{"type":`
	s := reportFor(t, claude, codexResult+"\n"+codexRequest)
	for _, want := range []string{"2 linked results", "1 malformed", "1 unsupported", "calls without time 1", "2  aws ecs update-service", "unverified", "result observed", "tool error", "unknown time"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in %s", want, s)
		}
	}
	if strings.Index(s, "input 2  Codex") < 0 || strings.Index(s, "input 2  Codex") > strings.Index(s, "input 1  Claude") || strings.Index(s, "tool error") > strings.Index(s, "unknown time") {
		t.Fatal(s)
	}
}

func TestAmbiguousResults(t *testing.T) {
	for _, tc := range []struct {
		inputs         []string
		calls, results string
	}{
		{[]string{codexRequest, codexResult}, "1 shell calls", "1 unlinked"},
		{[]string{codexRequest + "\n" + codexRequest + "\n" + codexResult}, "2 shell calls", "1 unlinked"},
		{[]string{codexRequest + "\n" + codexResult + "\n" + codexResult}, "1 shell calls", "2 unlinked"},
		{[]string{codexRequest + "\n" + `{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"private\u001b","content":"private"}]}}`}, "1 shell calls", "1 unlinked"},
	} {
		s := reportFor(t, tc.inputs...)
		for _, want := range []string{tc.calls, tc.results, "0 linked results", "no linked result"} {
			if !strings.Contains(s, want) {
				t.Fatal(s)
			}
		}
	}
}

func TestCodexCompletions(t *testing.T) {
	const failed = `{"type":"event_msg","payload":{"type":"item_completed","item":{"type":"CommandExecution","id":"private\u001b","command":["/bin/zsh","-lc","aws ecs update-service private\u001b"],"status":"failed","exit_code":1,"aggregated_output":"private","cwd":"private"}}}`
	const declined = `{"type":"event_msg","payload":{"type":"item_completed","item":{"type":"CommandExecution","command":["git","private"],"status":"declined"}}}`
	const done = `{"type":"event_msg","payload":{"type":"item_completed","item":{"type":"CommandExecution","command":["/bin/bash","-c","go test private"],"status":"completed","exit_code":0}}}`
	s := reportFor(t, strings.Join([]string{failed, declined, done}, "\n"))
	for _, want := range []string{"3 shell calls", "3 standalone completion records", "Codex completion", "1 direct aws", "command failed", "declined", "exit 0"} {
		if !strings.Contains(s, want) {
			t.Fatal(s)
		}
	}
	s = reportFor(t, strings.Join([]string{failed, codexRequest, codexResult}, "\n"))
	for _, want := range []string{"1 shell calls", "1 linked results", "0 standalone", "command failed", "0 unlinked"} {
		if !strings.Contains(s, want) {
			t.Fatal(s)
		}
	}
}

func TestCoverageCategories(t *testing.T) {
	data := `{"type":"session_meta"}
{"type":"event_msg","payload":{"type":"item_completed","item":{"type":"McpToolCall"}}}
{"type":"user","message":{"role":"user","content":"private"}}
{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"private"}]}}
{"type":"event_msg","payload":{"type":"item_completed","item":{"type":"Reasoning"}}}
{"type":"response_item","payload":{"type":"custom_tool_call","input":"private"}}
{"type":"response_item","payload":{"type":"function_call_output","call_id":"x","output":"private"}}
{"type":"response_item","payload":{"type":"function_call","name":"private","call_id":"x"}}
{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"x","name":"Read"},{"type":"tool_use","id":"y","name":"Bash","input":{"command":"private"}}]}}
{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"x","content":"private"}]}}
{"type":"event_msg","payload":{"type":"item_completed","item":{"type":"private"}}}
{"type":"response_item","payload":{"type":"function_call","name":"shell_command"}}
{"type":"event_msg","payload":{"type":"item_completed","item":{"type":"CommandExecution","command":42}}}`
	s := reportFor(t, data)
	for _, want := range []string{"1 shell calls", "requests without results 1", "4 messages/metadata", "2 other tool calls", "2 other tool results", "2 custom/MCP tool", "0 unlinked", "2 unsupported", "1 malformed"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in %s", want, s)
		}
	}
}

func TestSharedToolID(t *testing.T) {
	other := `{"type":"response_item","payload":{"type":"function_call","name":"private","call_id":"private\u001b"}}`
	s := reportFor(t, strings.Join([]string{codexRequest, codexResult, other}, "\n"))
	for _, want := range []string{"0 linked results", "1 unlinked", "requests without results 1", "0 other tool results"} {
		if !strings.Contains(s, want) {
			t.Fatal(s)
		}
	}
}
