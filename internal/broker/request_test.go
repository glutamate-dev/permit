package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/cli/proxy"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

const arnPrefix = "arn:aws:ecs:eu-central-1:000000000000:"

func TestECSDiscoveryRoundTrip(t *testing.T) {
	// Use the actual IDs returned by the proxy, not hardcoded short names.
	for _, pin := range []string{"demo", "*"} {
		s := testfixture.Scope
		s.Cluster = pin
		b := AWS{s, testfixture.Read}
		path := t.TempDir()
		dir, err := os.OpenRoot(path)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		journal := testfixture.ScopedJournal(t, t.TempDir(), "", b.Scope.Rules("session"))
		go func() { defer close(done); requestHandler(b.Handle).serve(ctx, dir, io.Discard, journal) }()
		t.Cleanup(func() { cancel(); <-done; dir.Close() })
		read := func(args ...string) string {
			t.Helper()
			var out bytes.Buffer
			if err := proxy.Client(path, args, &out); err != nil {
				t.Fatal(args, err)
			}
			return strings.TrimSpace(out.String())
		}
		cluster := read("ecs", "list-clusters", "--query", "clusterArns[0]", "--output", "text")
		service := read("ecs", "list-services", "--cluster", cluster, "--query=serviceArns[0]", "--output=text")
		got := read("--region=eu-central-1", "ecs", "describe-services", "--cluster="+cluster, "--services", service, "--query", "services[0].[serviceName,runningCount,desiredCount,deployments[0].rolloutState]", "--output", "text")
		if got != "api\t1\t4\tFAILED" || !strings.HasPrefix(service, arnPrefix) {
			t.Fatal(cluster, service, got)
		}
		if got := read("ecs", "service-status", "--cluster", cluster); !json.Valid([]byte(got)) {
			t.Fatal(got)
		}
		for _, tc := range []struct{ line, code, hint string }{
			{"ecs describe-services --cluster demo", "usage", "--services"},
			{"ecs describe-services --cluster demo --services " + arnPrefix + "service/other/secret", "scope", "ARN"},
			{"ecs update-service --cluster demo --service secret", "policy", "changes a lasting setting"},
		} {
			if pin == "*" && tc.hint == "ARN" {
				continue // without a limit, AWS decides
			}
			var problem *policy.Problem
			err := proxy.Client(path, strings.Fields(tc.line), io.Discard)
			if !errors.As(err, &problem) || policy.Code(err) != tc.code || !strings.Contains(err.Error(), tc.hint) || strings.Contains(err.Error(), "secret") {
				t.Fatalf("%s: %v", tc.line, err)
			}
		}
	}
}
