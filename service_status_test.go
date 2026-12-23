package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestServiceBatches(t *testing.T) {
	var names []string
	for i := range 23 {
		names = append(names, fmt.Sprintf("api%02d", i))
	}
	calls, checks := 0, 0
	b := broker{testScope, func(args ...string) ([]byte, error) {
		if args[0] == "sts" {
			checks++
			return fixtureRead(args...)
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
	if strings.Contains(string(result), "_permitOmitted") {
		t.Fatal("unexpected omission", string(result))
	}
	names = []string{"--profile"}
	if _, err = b.execute(args); err == nil || calls != 3 {
		t.Fatal("unvalidated service reached CLI")
	}
}

func TestServiceOmissions(t *testing.T) {
	const arn = "arn:aws:ecs:eu-central-1:000000000000:service/demo/api"
	arns := []string{arn}
	b := broker{testScope, func(args ...string) ([]byte, error) {
		switch args[1] {
		case "list-services":
			return json.Marshal(map[string]any{"serviceArns": arns})
		case "describe-services":
			return []byte(`{"services":[{"serviceName":"api","status":"hidden text","runningCount":0,"desiredCount":1,"pendingCount":0}]}`), nil
		}
		return fixtureRead(args...)
	}}
	args := strings.Fields("ecs service-status --cluster demo")
	out, err := b.execute(args)
	if err != nil || strings.Contains(string(out), "hidden") || !strings.Contains(string(out), `"_permitOmitted":["services.status"]`) {
		t.Fatal(string(out), err)
	}
	arns = append(arns, "hidden text")
	if out, err = b.execute(args); err == nil {
		t.Fatal("incomplete service list accepted", string(out))
	}
}
