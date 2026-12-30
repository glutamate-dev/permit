package cli

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestReconcileOptions(t *testing.T) {
	o, err := parseReconcile(nil)
	if err != nil || o.since != 7*24*time.Hour || o.regions != nil || o.json {
		t.Fatal(o, err)
	}
	o, err = parseReconcile(strings.Fields("--since 30d --profile audit --account 000000000000 --region eu-central-1,us-east-1 --json --focus --pipeline deploy,gitlab"))
	if err != nil || !o.focus || !slices.Equal(o.pipelines, []string{"deploy", "gitlab"}) || o.since != 30*24*time.Hour || !slices.Equal(o.regions, []string{"eu-central-1", "us-east-1"}) || o.profile != "audit" || !o.json {
		t.Fatal(o, err)
	}
	for _, line := range []string{"extra", "--since 0d", "--since -1h", "--since 91d", "--since 2161h", "--since soon", "--since d", "--since 99999999999999d",
		"--region EU", "--region eu-central-1,", "--region eu-central-1,eu-central-1", "--region *",
		"--profile audit", "--profile audit --region eu-central-1", "--account 000000000000 --region eu-central-1", "--demo", "--pipeline a,", "--pipeline role/a"} {
		if _, err := parseReconcile(strings.Fields(line)); err == nil {
			t.Error(line)
		}
	}
	// Nothing below may reach a host CLI.
	t.Setenv("PATH", t.TempDir())
	var out bytes.Buffer
	if err := reconcile([]string{"--help"}, &out, &out); err != nil || !strings.Contains(out.String(), ReconcileUsage) {
		t.Fatal(out.String(), err)
	}
	for _, line := range []string{"--profile --bad --account 000000000000 --region eu-central-1", "--profile audit --account 1 --region eu-central-1"} {
		if err := reconcile(strings.Fields(line), &out, &out); err == nil {
			t.Error(line)
		}
	}
}
