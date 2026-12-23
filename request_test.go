package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

const arnPrefix = "arn:aws:ecs:eu-central-1:000000000000:"

func TestECSDiscoveryRoundTrip(t *testing.T) {
	// Use the actual IDs returned by the proxy, not hardcoded short names.
	for _, pin := range []string{"demo", "*"} {
		s := demoScope
		s.Cluster = pin
		b := broker{s, demoRead}
		path := t.TempDir()
		dir, err := os.OpenRoot(path)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); requestHandler(b.tracked).serve(ctx, dir, io.Discard, nil) }()
		t.Cleanup(func() { cancel(); <-done; dir.Close() })
		read := func(args ...string) string {
			t.Helper()
			var out bytes.Buffer
			if err := client(path, args, &out); err != nil {
				t.Fatal(args, err)
			}
			return strings.TrimSpace(out.String())
		}
		cluster := read("ecs", "list-clusters", "--query", "clusterArns[0]", "--output", "text")
		service := read("ecs", "list-services", "--cluster", cluster, "--query=serviceArns[0]", "--output=text")
		got := read("--region=eu-central-1", "ecs", "describe-services", "--services", service, "--cluster="+cluster, "--query", "services[0].[serviceName,runningCount,desiredCount,deployments[0].rolloutState]", "--output", "text")
		if got != "api\t1\t4\tFAILED" || !strings.HasPrefix(service, arnPrefix) {
			t.Fatal(cluster, service, got)
		}
		if got := read("ecs", "service-status", "--cluster", cluster); !json.Valid([]byte(got)) {
			t.Fatal(got)
		}
		for _, tc := range []struct{ line, code, hint string }{
			{"ecs describe-services --cluster demo", "usage", "--services"},
			{"ecs describe-services --cluster demo --services " + arnPrefix + "service/other/secret", "scope", "ARN"},
			{"ecs update-service --cluster demo --service secret", "policy", "Read-only"},
		} {
			var problem *requestError
			err := client(path, strings.Fields(tc.line), io.Discard)
			if !errors.As(err, &problem) || requestCode(err) != tc.code || !strings.Contains(err.Error(), tc.hint) || strings.Contains(err.Error(), "secret") {
				t.Fatalf("%s: %v", tc.line, err)
			}
		}
	}
}

func TestScopedECSInput(t *testing.T) {
	s := demoScope
	s.Cluster = "*"
	for _, tc := range []struct{ line, want string }{
		{"ecs list-services", "ecs list-services --cluster default"},
		{"ecs describe-services --services api", "ecs describe-services --cluster default --services api"},
		{"ecs describe-clusters --clusters " + arnPrefix + "cluster/other", "ecs describe-clusters --clusters other"},
		{"ecs describe-services --services " + arnPrefix + "service/other/api web --cluster " + arnPrefix + "cluster/other", "ecs describe-services --cluster other --services api web"},
		{"ecs describe-tasks --cluster " + arnPrefix + "cluster/other --tasks " + arnPrefix + "task/other/abc", "ecs describe-tasks --cluster other --tasks abc"},
	} {
		cmd, err := s.command(strings.Fields(tc.line))
		if err != nil || !slices.Equal(cmd, strings.Fields(tc.want)) {
			t.Fatal(tc.line, cmd, err)
		}
	}
	b := broker{s, func(...string) ([]byte, error) { t.Fatal("called host"); return nil, nil }}
	for _, line := range []string{
		"ecs describe-services --cluster demo --services " + arnPrefix + "service/other/api",
		"ecs describe-services --cluster demo --services " + arnPrefix + "service/api",
		"ecs describe-services --cluster demo --services " + arnPrefix + "service/demo/--debug",
		"ecs describe-services --cluster demo --services api " + arnPrefix + "service/other/web",
		"ecs describe-services --cluster demo --services arn:aws:ecs:eu-west-1:000000000000:service/demo/api",
		"ecs list-services --cluster arn:aws:ecs:eu-central-1:111111111111:cluster/demo",
		"ecs list-services --cluster " + arnPrefix + "cluster/../demo",
		"ecs service-status --cluster " + arnPrefix + "cluster/*",
		"ecs list-services --cluster=demo --cluster demo",
		"ecs describe-services --cluster demo --services=api --profile=other",
		"ecs list-tasks --cluster demo --service-name? api",
		"ecs list-services --cluster demo --region=other",
		"ecs describe-services --services api --cluster demo --endpoint-url=https://example.com",
	} {
		if _, err := b.execute(strings.Fields(line)); !errors.Is(err, errDenied) {
			t.Fatal(line, err)
		}
	}
	b.Cluster = "demo"
	if _, err := b.execute([]string{"ecs", "list-services", "--cluster", arnPrefix + "cluster/other"}); requestCode(err) != "scope" {
		t.Fatal(err)
	}
	b.Cluster = ""
	if _, err := b.execute([]string{"ecs", "list-services"}); requestCode(err) != "scope" {
		t.Fatal(err)
	}
}

func TestOptionalClusterAndLegacySetup(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	c := newConsole(home, cwd, scope{}, false, true)
	press(c, "audit\r123456789012\reu-central-1\r\r")
	if c.page != review || c.proposed().Cluster != "*" || !strings.Contains(render(t, c, 80, 24), "ECS all clusters") {
		t.Fatal(c.draft, c.page)
	}
	for _, value := range []string{"", "*", "demo"} {
		s := testScope
		s.Cluster = value
		if _, err := settings(home, cwd, &s); err != nil {
			t.Fatal(err)
		}
		stored, err := settings(home, cwd, nil)
		c = newConsole(home, cwd, stored, false, true)
		if err != nil || c.proposed() != s || localCluster(clusterInput(value)) != value {
			t.Fatal(value, c.proposed(), err)
		}
	}
	if localCluster("") != "*" || localCluster("-") != "" {
		t.Fatal("bad default")
	}
}
