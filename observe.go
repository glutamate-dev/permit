package main

import (
	"bufio"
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
	when           time.Time
	source, action string
}

type transcriptRecord struct {
	Timestamp string
	Type      string
	Message   struct {
		Role    string
		Content json.RawMessage
	}
	Payload struct {
		Type      string
		Name      string
		Arguments string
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

func parseRecord(line []byte, add func(observation)) bool {
	var r transcriptRecord
	if json.Unmarshal(line, &r) != nil {
		return false
	}
	t, _ := time.Parse(time.RFC3339Nano, r.Timestamp)
	switch r.Type {
	case "assistant":
		if r.Message.Role != "assistant" {
			return true
		}
		var blocks []struct {
			Type, Name string
			Input      struct{ Command string }
		}
		if json.Unmarshal(r.Message.Content, &blocks) != nil {
			return false
		}
		for _, b := range blocks {
			if b.Type == "tool_use" && b.Name == "Bash" {
				add(observation{t, "Claude", commandLabel(b.Input.Command)})
			}
		}
	case "response_item":
		if r.Payload.Type != "function_call" || r.Payload.Name != "exec_command" {
			return true
		}
		var args struct{ Cmd string }
		if json.Unmarshal([]byte(r.Payload.Arguments), &args) != nil {
			return false
		}
		add(observation{t, "Codex", commandLabel(args.Cmd)})
	}
	return true
}

func observe(paths []string, out io.Writer) error {
	if len(paths) == 0 {
		return fmt.Errorf("usage: permit observe SESSION.jsonl [...]")
	}
	var events []observation
	bad, aws := 0, 0
	for i, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("cannot open input %d", i+1)
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
		for scanner.Scan() {
			if !parseRecord(scanner.Bytes(), func(e observation) {
				events = append(events, e)
				if strings.HasPrefix(e.action, "aws ") {
					aws++
				}
			}) {
				bad++
			}
		}
		f.Close()
		if scanner.Err() != nil {
			return fmt.Errorf("cannot scan input %d (maximum line size 16 MiB)", i+1)
		}
	}
	sort.SliceStable(events, func(i, j int) bool {
		return !events[i].when.IsZero() && (events[j].when.IsZero() || events[i].when.Before(events[j].when))
	})
	fmt.Fprintf(out, "Transcript requests only · %d shell calls · %d direct aws prefixes · %d malformed records\n", len(events), aws, bad)
	for _, e := range events {
		stamp := "unknown time"
		if !e.when.IsZero() {
			stamp = e.when.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(out, "%-20s  %-6s  %s\n", stamp, e.source, e.action)
	}
	return nil
}
