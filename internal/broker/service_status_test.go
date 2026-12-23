package broker

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestServiceBatches(t *testing.T) {
	var names []string
	for i := range 23 {
		names = append(names, fmt.Sprintf("api%02d", i))
	}
	calls, checks := 0, 0
	b := AWS{testfixture.Scope, func(args ...string) ([]byte, error) {
		if args[0] == "sts" {
			checks++
			return testfixture.Read(args...)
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
	home := t.TempDir()
	j := testfixture.Journal(t, home)
	result, err := b.Tracked(args, j)
	if err != nil || calls != 3 || checks != 4 || strings.Contains(string(result), "hidden") || !strings.Contains(string(result), `"unknown":["api01"]`) || !strings.Contains(string(result), `"_permitTruncated":true`) || strings.Count(string(result), "runningCount") != 22 {
		t.Fatal(string(result), err, calls, checks)
	}
	if strings.Contains(string(result), "_permitOmitted") {
		t.Fatal("unexpected omission", string(result))
	}
	if err := j.Close(false); err != nil {
		t.Fatal(err)
	}
	report, err := audit.ReadActivity(home, time.Time{}, true)
	if err != nil || len(report.Sessions) != 1 {
		t.Fatal(report, err)
	}
	session := report.Sessions[0]
	if session.Reads != 1 || session.Partial != 1 || session.Services != 22 || len(session.Events) == 0 {
		t.Fatalf("unexpected summary %+v", session)
	}
	first := session.Events[0]
	if first.Decision == nil || first.Decision.ID != "aws.ecs.service-status" || !slices.Contains(session.Effective.Rules, first.Decision.Ref) {
		t.Fatal(first)
	}
	var operations, results int
	var targeted, returned []string
	for _, ev := range session.Events {
		if ev.Request != first.Request {
			t.Fatal("request split across traces")
		}
		switch ev.Kind {
		case "operation":
			operations++
			for _, r := range ev.Resources {
				if r.Kind == "services" {
					targeted = append(targeted, r.Name)
				}
			}
		case "result":
			results++
			if ev.Status != "ok" || ev.Call != results {
				t.Fatal(ev)
			}
		case "returned":
			for _, r := range ev.Resources {
				if r.Kind == "services.serviceName" {
					returned = append(returned, r.Name)
				}
			}
		}
	}
	if operations != 8 || results != 8 || !slices.Equal(targeted, names) || len(returned) != 22 || slices.Contains(returned, "api01") {
		t.Fatal(operations, results, targeted, returned)
	}
	names = []string{"--profile"}
	if _, err = b.Tracked(args, testfixture.Journal(t, t.TempDir())); err == nil || calls != 3 {
		t.Fatal("unvalidated service reached CLI")
	}
}

func TestServiceOmissions(t *testing.T) {
	const arn = "arn:aws:ecs:eu-central-1:000000000000:service/demo/api"
	arns := []string{arn}
	b := AWS{testfixture.Scope, func(args ...string) ([]byte, error) {
		switch args[1] {
		case "list-services":
			return json.Marshal(map[string]any{"serviceArns": arns})
		case "describe-services":
			return []byte(`{"services":[{"serviceName":"api","status":"hidden text","runningCount":0,"desiredCount":1,"pendingCount":0}]}`), nil
		}
		return testfixture.Read(args...)
	}}
	args := strings.Fields("ecs service-status --cluster demo")
	out, err := b.Tracked(args, testfixture.Journal(t, t.TempDir()))
	if err != nil || strings.Contains(string(out), "hidden") || !strings.Contains(string(out), `"_permitOmitted":["services.status"]`) {
		t.Fatal(string(out), err)
	}
	arns = append(arns, "hidden text")
	if out, err = b.Tracked(args, testfixture.Journal(t, t.TempDir())); err == nil {
		t.Fatal("incomplete service list accepted", string(out))
	}
}
