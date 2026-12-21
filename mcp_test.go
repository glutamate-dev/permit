package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestMCP(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); broker{testScope, demoRead}.serve(ctx, root, io.Discard) }()
	defer func() { cancel(); <-done }()
	input := `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":"list","method":"tools/list"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ecs_service_status","arguments":{"cluster":"demo"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ecs_service_status","arguments":{"cluster":"other"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ecs_update_service","arguments":{"cluster":"demo"}}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ecs_list_clusters","arguments":{"profile":"hidden"}}}
{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"ecs_list_services","arguments":{"cluster":"demo"}}}
`
	var buf bytes.Buffer
	if err = serveMCP([]string{dir, "demo", "demo"}, strings.NewReader(input), &buf); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 7 {
		t.Fatal(buf.String())
	}
	for i, s := range lines {
		var msg struct {
			Result struct {
				IsError         bool
				Tools           []tool
				ProtocolVersion string
				Content         []struct{ Text string }
			}
		}
		if json.Unmarshal([]byte(s), &msg) != nil {
			t.Fatal(s)
		}
		r := msg.Result
		switch i {
		case 0:
			if r.ProtocolVersion != "2025-06-18" {
				t.Fatal(s)
			}
		case 1:
			if len(r.Tools) != 5 || !strings.Contains(s, "ecs_service_status") {
				t.Fatal(s)
			}
		case 2:
			if r.IsError || len(r.Content) != 1 || !strings.Contains(r.Content[0].Text, `"runningCount": 1`) || strings.Contains(r.Content[0].Text, "deployments") {
				t.Fatal(s)
			}
		case 6:
			if r.IsError || !strings.Contains(s, "service/demo/api") {
				t.Fatal(s)
			}
		default:
			if !r.IsError || strings.Contains(s, "permit aws help") {
				t.Fatal(s)
			}
		}
	}
}

func TestMCPTools(t *testing.T) {
	names := map[string]bool{}
	for _, v := range toolsFor("demo", false) {
		if names[v.Name] || !v.Annotations["readOnlyHint"] || v.Annotations["destructiveHint"] {
			t.Fatal(v.Name)
		}
		names[v.Name] = true
	}
	if len(names) != len(operations)+1 {
		t.Fatal(names)
	}
	for _, v := range toolsFor("", false) {
		if strings.Contains(v.options, "cluster ") || strings.HasPrefix(v.options, "cluster") {
			if v.options != "cluster-identifier?" {
				t.Fatal(v.Name)
			}
		}
	}
}

func TestServiceBatches(t *testing.T) {
	var names []string
	for i := range 23 {
		names = append(names, fmt.Sprintf("api%02d", i))
	}
	calls, checks := 0, 0
	b := broker{testScope, func(args ...string) ([]byte, error) {
		if args[0] == "sts" {
			checks++
			return demoRead(args...)
		}
		if args[1] == "list-services" {
			var arns []string
			for _, name := range names {
				arns = append(arns, "arn:aws:ecs:eu-central-1:000000000000:service/demo/"+name)
			}
			return json.Marshal(map[string]any{"serviceArns": arns, "NextToken": "hidden"})
		}
		if !slices.Equal(args[:5], []string{"ecs", "describe-services", "--cluster", "demo", "--services"}) || len(args) > 15 {
			t.Fatal(args)
		}
		calls++
		var services []map[string]any
		for _, name := range args[5:] {
			if name != "api01" {
				services = append(services, map[string]any{"serviceName": name, "runningCount": 0, "desiredCount": 1, "pendingCount": 0, "events": "hidden"})
			}
		}
		return json.Marshal(map[string]any{"services": services})
	}}
	args := strings.Fields("ecs service-status --cluster demo")
	result, err := b.execute(args)
	if err != nil || calls != 3 || checks != 4 || strings.Contains(string(result), "hidden") || !strings.Contains(string(result), `"unknown":["api01"]`) || !strings.Contains(string(result), `"_permitTruncated":true`) || strings.Count(string(result), "runningCount") != 22 {
		t.Fatal(string(result), err, calls, checks)
	}
	names = []string{"--profile"}
	if _, err = b.execute(args); err == nil || calls != 3 {
		t.Fatal("unvalidated service reached CLI")
	}
}
