package observe

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

// Transcripts are untrusted evidence of tool requests. Never echo arbitrary
// transcript strings (including prompts, command arguments and terminal escapes).
type observation struct {
	when                   time.Time
	input                  int
	source, action, result string
	standalone, linked     bool
}

type coverage struct {
	background, otherCalls, otherResults, customRecords               int
	malformed, unsupported, unmatched, missingTime, matched, requests int
}

type callKey struct{ source, id string }
type association struct {
	request, requests, results, others int
	completions                        []int
	status                             string
}

// IDs are scoped to one input and one agent. Delay pairing until EOF so a
// replayed request or result cannot silently change an earlier association.
type importer struct {
	input  int
	events []observation
	calls  map[callKey]*association
	*coverage
}

func (im *importer) call(source, id string) *association {
	key := callKey{source, id}
	if im.calls[key] == nil {
		im.calls[key] = new(association)
	}
	return im.calls[key]
}

func (im *importer) request(t time.Time, source, id, cmd string) {

	if id != "" {
		c := im.call(source, id)
		c.requests++
		c.request = len(im.events)
	}

	im.events = append(im.events, observation{when: t, input: im.input, source: source, action: commandLabel(cmd), result: "no linked result"})
}

func (im *importer) otherTool(source, id string) {
	im.otherCalls++
	if id != "" {
		im.call(source, id).others++
	}
}

func (im *importer) result(source, id string, failed *bool) {
	if id == "" {
		im.unmatched++
		return
	}
	c := im.call(source, id)
	c.results++
	c.status = "result observed"
	if failed != nil && *failed {
		c.status = "tool error"
	}
}

// Codex can report a completed command without a separate shell request.
// Keep the completion time and status, without interpreting wrapper code.
func (im *importer) completion(t time.Time, raw json.RawMessage) bool {
	var item struct {
		Type, ID, Status string
		Command          []string
		ExitCode         *int `json:"exit_code"`
	}
	if json.Unmarshal(raw, &item) != nil || item.Type == "" {
		im.malformed++
		return true
	}
	switch item.Type {
	case "McpToolCall":
		im.customRecords++
		return true
	case "ContextCompaction", "Plan", "AgentMessage", "UserMessage", "Reasoning", "ImageView", "FileChange", "Extension":
		im.background++
		return true
	case "CommandExecution":
	default:
		return false
	}
	argv := item.Command
	if len(argv) == 0 || argv[0] == "" {
		im.malformed++
		return true
	}
	cmd := strings.Join(argv, " ")
	if len(argv) == 3 && (argv[1] == "-lc" || argv[1] == "-c") {
		switch argv[0] {
		case "/bin/zsh", "/bin/bash", "/bin/sh", "zsh", "bash", "sh":
			cmd = argv[2]
		}
	}
	status := "completion observed"
	switch {
	case item.Status == "declined":
		status = "declined"
	case item.Status == "failed" || (item.ExitCode != nil && *item.ExitCode != 0):
		status = "command failed"
	case item.ExitCode != nil:
		status = "exit 0"
	}
	e := observation{when: t, input: im.input, source: "Codex completion", action: commandLabel(cmd), result: status, standalone: true}
	if item.ID != "" {
		c := im.call("Codex", item.ID)
		c.completions = append(c.completions, len(im.events))
	}
	im.events = append(im.events, e)
	return true
}

func (im *importer) finish() {
	for _, c := range im.calls {
		// Shared IDs cannot reliably attribute output to either tool.
		if c.others > 0 {
			if c.others == 1 && c.requests == 0 && len(c.completions) == 0 && c.results == 1 {
				im.otherResults++
			} else {
				im.unmatched += c.results
			}
			continue
		}
		if c.requests == 1 && len(c.completions) == 1 {
			e := &im.events[c.completions[0]]
			im.events[c.request].result = e.result
			e.source = ""
			im.events[c.request].linked = true
			if c.results > 1 {
				im.unmatched += c.results
			}
		} else if c.requests == 1 && c.results == 1 {
			im.events[c.request].result = c.status
			im.events[c.request].linked = true
		} else {
			im.unmatched += c.results
		}
	}
}

func commandLabel(command string) string {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return "shell"
	}
	switch fields[0] {
	case "aws":
		if len(fields) >= 3 {
			switch op := fields[1] + " " + fields[2]; op {
			case "sts get-caller-identity", "ecs list-clusters", "ecs list-services", "ecs describe-services", "ecs update-service":
				return "aws " + op
			}
		}
		return "aws (unclassified)"
	case "git", "go", "npm", "docker", "kubectl", "tofu", "terraform", "make":
		return fields[0]
	}
	return "shell"
}

func (im *importer) parse(line []byte) {
	var r struct {
		Timestamp, Type string
		Message         struct {
			Role    string
			Content json.RawMessage
		}
		Payload struct {
			Type, Name              string
			CallID                  string `json:"call_id"`
			Arguments, Output, Item json.RawMessage
		}
	}
	if json.Unmarshal(line, &r) != nil || r.Type == "" {
		im.malformed++
		return
	}
	t, _ := time.Parse(time.RFC3339Nano, r.Timestamp)
	switch r.Type {
	case "compacted", "session_meta", "turn_context", "token_usage_record", "world_state",
		"mode", "permission-mode", "session-owner", "file-history-snapshot", "atis-latch",
		"attachment", "api-request-shape", "api-request-blob", "api-request", "last-prompt",
		"ai-title", "cost-state", "api-request-route", "tools-used", "call-started",
		"file-history-delta", "agent-name", "system", "pr-link", "queue-operation",
		"worktree-state", "relocated", "fork-context-ref":
		im.background++
		return
	case "assistant", "user":
		if r.Message.Role == r.Type && bytes.HasPrefix(r.Message.Content, []byte{'"'}) {
			im.background++
			return
		}
		if r.Message.Role != r.Type || !bytes.HasPrefix(r.Message.Content, []byte("[")) {
			break
		}
		var blocks []struct {
			Type, Name, ID string
			Input, Content json.RawMessage
			ToolUseID      string `json:"tool_use_id"`
			IsError        *bool  `json:"is_error"`
		}
		if json.Unmarshal(r.Message.Content, &blocks) != nil {
			im.malformed++
			return
		}
		recognized, unknown := false, false
		for _, b := range blocks {
			switch {
			case r.Type == "assistant" && b.Type == "tool_use" && b.Name == "Bash":
				recognized = true
				var input struct{ Command string }
				if json.Unmarshal(b.Input, &input) != nil || input.Command == "" {
					im.malformed++
					continue
				}
				im.request(t, "Claude", b.ID, input.Command)
			case r.Type == "assistant" && b.Type == "tool_use" && b.Name != "":
				recognized = true
				im.otherTool("Claude", b.ID)
			case b.Type == "text" || b.Type == "thinking" || b.Type == "image" || b.Type == "redacted_thinking":
			case r.Type == "user" && b.Type == "tool_result":
				recognized = true
				if len(b.Content) == 0 && b.IsError == nil {
					im.malformed++
					continue
				}
				im.result("Claude", b.ToolUseID, b.IsError)
			default:
				unknown = true
			}
		}
		if unknown {
			im.unsupported++
		} else if !recognized {
			im.background++
		}
		return
	case "event_msg":
		switch r.Payload.Type {
		case "item_completed":
			if !im.completion(t, r.Payload.Item) {
				im.unsupported++
			}
			return
		case "token_count", "thread_settings_applied", "task_started", "task_complete", "raw_response_completed", "turn_aborted", "user_message", "agent_message", "agent_reasoning":
			im.background++
			return
		}
	case "response_item":
		p := r.Payload
		switch {
		case p.Type == "function_call" && p.Name == "exec_command":
			var encoded string
			var args struct{ Cmd string }
			if json.Unmarshal(p.Arguments, &encoded) != nil || json.Unmarshal([]byte(encoded), &args) != nil || args.Cmd == "" {
				im.malformed++
				return
			}
			im.request(t, "Codex", p.CallID, args.Cmd)
			return
		case p.Type == "function_call" && p.Name != "" && p.Name != "shell" && p.Name != "shell_command":
			im.otherTool("Codex", p.CallID)
			return
		case p.Type == "custom_tool_call" || p.Type == "custom_tool_call_output":
			im.customRecords++
			return
		case p.Type == "message" || p.Type == "reasoning" || p.Type == "additional_tools" || p.Type == "compaction" || p.Type == "configuration_update":
			im.background++
			return
		case p.Type == "function_call_output":
			if len(p.Output) == 0 || string(p.Output) == "null" {
				im.malformed++
				return
			}
			im.result("Codex", p.CallID, nil)
			return
		}
	}
	im.unsupported++
}

func report(s selection, out io.Writer) error {
	var events []observation
	var counts coverage
	operations := map[string]int{}
	aws := 0
	for i, path := range s.paths {
		f, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("cannot open input %d", i+1)
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
		im := importer{input: i + 1, calls: make(map[callKey]*association), coverage: &counts}
		for scanner.Scan() {
			im.parse(scanner.Bytes())
		}
		im.finish()
		for _, e := range im.events {
			if e.source == "" {
				continue
			}
			// Match over the entire input before selecting rows by their timeline time.
			if e.when.IsZero() {
				counts.missingTime++
			}
			if !s.end.IsZero() && (e.when.IsZero() || e.when.Before(s.start) || e.when.After(s.end)) {
				continue
			}
			if !e.standalone {
				counts.requests++
			}
			if e.linked {
				counts.matched++
			}
			events = append(events, e)
		}
		f.Close()
		if scanner.Err() != nil {
			return fmt.Errorf("cannot scan input %d (maximum line size 16 MiB)", i+1)
		}
	}
	sort.SliceStable(events, func(i, j int) bool {
		return !events[i].when.IsZero() && (events[j].when.IsZero() || events[i].when.Before(events[j].when))
	})
	for _, e := range events {
		if strings.HasPrefix(e.action, "aws ") {
			aws++
			operations[e.action]++
		}
	}
	w := bufio.NewWriter(out)
	if s.discovered {
		fmt.Fprintf(w, "Local JSONL files · ~/.claude/projects %d · ~/.codex/sessions %d\n", s.claude, s.codex)
	} else {
		fmt.Fprintf(w, "Selected files · %d\n", len(s.paths))
	}
	if !s.end.IsZero() {
		fmt.Fprintf(w, "Window · %s through %s · UTC\n", s.start.UTC().Format(time.RFC3339Nano), s.end.UTC().Format(time.RFC3339Nano))
		fmt.Fprintf(w, "Excluded %d undated calls · import and skipped counts cover entire files\n", counts.missingTime)

	}
	if len(events) == 0 {
		fmt.Fprintln(w, "No matching shell calls.")
	}
	fmt.Fprintf(w, "Transcript · %d shell calls · %d direct aws prefixes · %d linked results · %d standalone completion records\n", len(events), aws, counts.matched, len(events)-counts.requests)
	fmt.Fprintf(w, "Shell coverage · requests without results %d", counts.requests-counts.matched)
	if s.end.IsZero() {
		fmt.Fprintf(w, " · calls without time %d", counts.missingTime)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Import · %d malformed records/blocks · %d unsupported records · %d unlinked results\n", counts.malformed, counts.unsupported, counts.unmatched)
	fmt.Fprintf(w, "Skipped · %d messages/metadata · %d other tool calls · %d other tool results · %d custom/MCP tool records\n", counts.background, counts.otherCalls, counts.otherResults, counts.customRecords)
	fmt.Fprintln(w, "API authorization and infrastructure changes are unverified.")
	if aws > 0 {
		fmt.Fprintln(w, "\nAWS command prefixes by service and operation")
		var labels []string
		for label := range operations {
			labels = append(labels, label)
		}
		sort.Strings(labels)
		for _, label := range labels {
			fmt.Fprintf(w, "  %4d  %s\n", operations[label], label)
		}
	}
	fmt.Fprintln(w, "\nTimeline (UTC, standalone records use completion time)")
	for _, e := range events {
		stamp := "unknown time"
		if !e.when.IsZero() {
			stamp = e.when.UTC().Format(time.RFC3339Nano)
		}
		fmt.Fprintf(w, "%-20s  input %d  %-16s  %-28s  %s\n", stamp, e.input, e.source, e.action, e.result)
	}
	return w.Flush()
}
