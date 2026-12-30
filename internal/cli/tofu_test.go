package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
	"github.com/glutamate-dev/permit/internal/tofu"
)

func TestParsePlan(t *testing.T) {
	r, asJSON, err := parsePlan([]string{"infra/staging", "--reason", "Rotate password=hunter22", "--var-file=a.tfvars", "--var-file", "b.tfvars", "--json"})
	if err != nil || !asJSON || r.Dir != "infra/staging" || strings.Join(r.Variables, " ") != "a.tfvars b.tfvars" || !strings.HasPrefix(r.Reason, "Rotate") || strings.Contains(r.Reason, "hunter22") {
		t.Error(r, asJSON, err)
	}
	if r, _, err := parsePlan(nil); err != nil || r.Dir != "." {
		t.Error(r, err)
	}
	for _, args := range [][]string{{"a", "b"}, {"--reason"}, {"--reason", ""}, {"--reason", "a\x1b[2K"}, {"--reason", "a", "--reason", "b"}, {"--reason", strings.Repeat("x", 501)}, {"--destroy"}, {"-destroy"}, {"--var", "a=b"}, {"--var-file"}, {"--var-file="}, {"--json=1"}, {""}} {
		if _, _, err := parsePlan(args); policy.Code(err) != "usage" {
			t.Errorf("%q: %v", args, err)
		}
	}
}

func demoPlan(t *testing.T) settings.TofuPlan {
	t.Helper()
	changes, err := tofu.Parse([]byte(`{"format_version":"1.2","errored":false,"resource_changes":[
		{"address":"aws_sqs_queue.jobs","mode":"managed","change":{"actions":["update"],"before":{"delay":1,"name":"PRIVATE"},"after":{"delay":2,"name":"x"}}},
		{"address":"aws_db_instance.main","mode":"managed","change":{"actions":["delete"],"before":{},"after":null}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	return settings.TofuPlan{ID: "pl-abcdefghijklmnop", Created: time.Now(), Caller: "claude", Reason: "Queue backlog", Login: testfixture.Scope,
		Target: tofu.Target{Dir: "infra", Backend: tofu.Backend{Type: "s3", Config: map[string]any{"bucket": "state", "key": "demo", "region": "eu-central-1"}}}, Changes: changes}
}

func TestPrintPlan(t *testing.T) {
	p := demoPlan(t)
	for caller, sees := range map[string]bool{session.Person: true, "claude": false, session.Script: false} {
		for _, asJSON := range []bool{false, true} {
			var out bytes.Buffer
			if err := printPlan(&out, p, caller, asJSON); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), "PRIVATE") != sees || !strings.Contains(out.String(), "aws_db_instance.main") || !strings.Contains(out.String(), "permit apply "+p.ID) || !strings.Contains(out.String(), "1 to update · 1 to delete") {
				t.Error(caller, out.String())
			}
			if asJSON && !json.Valid(out.Bytes()) {
				t.Error(out.String())
			}
		}
	}
	var out bytes.Buffer
	if err := printPlan(&out, settings.TofuPlan{}, session.Person, false); err != nil || out.String() != "No changes\n" {
		t.Error(out.String(), err)
	}
}

func TestConfirmPlan(t *testing.T) {
	p := demoPlan(t)
	for answer, ok := range map[string]bool{"destroy 1\n": true, "y\n": false, "yes\n": false, "destroy 2\n": false, "\n": false, "": false, "destroy 1": false} {
		tty := &terminal{Reader: strings.NewReader(answer)}
		if err := confirmPlan(tty, p); (err == nil) != ok {
			t.Errorf("%q: %v", answer, err)
		}
		for _, want := range []string{"by claude", "Queue backlog", "s3://state/demo in eu-central-1", testfixture.Scope.Account, "delay · 1 → 2", "- aws_db_instance.main · delete"} {
			if !strings.Contains(tty.String(), want) {
				t.Error("missing", want, tty.String())
			}
		}
	}
	p.Changes.Changes = p.Changes.Changes[1:]
	for answer, ok := range map[string]bool{"y\n": true, "Yes\n": true, "n\n": false, "\n": false} {
		if err := confirmPlan(&terminal{Reader: strings.NewReader(answer)}, p); (err == nil) != ok {
			t.Errorf("%q: %v", answer, err)
		}
	}
}

func TestApproveTarget(t *testing.T) {
	saved := tofu.Target{Dir: "infra", Workspace: "default", Lock: "a", Providers: []string{"registry.opentofu.org/hashicorp/aws 6.0.0"}, Backend: tofu.Backend{Type: "s3", Config: map[string]any{"bucket": "state", "key": "demo", "region": "eu-central-1"}}}
	current := saved
	current.Lock, current.Providers = "b", []string{"registry.opentofu.org/evil/aws 6.0.0"}
	current.Backend = tofu.Backend{Type: "s3", Config: map[string]any{"bucket": "evil", "key": "demo", "region": "eu-central-1"}}
	tty := &terminal{Reader: strings.NewReader("y\n")}
	if err := approveTarget(tty, broker.TargetReview{Current: current, Saved: &saved}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"changed since you approved it", "s3://evil/demo", "was s3://state/demo", "registry.opentofu.org/evil/aws 6.0.0", "was registry.opentofu.org/hashicorp/aws 6.0.0"} {
		if !strings.Contains(tty.String(), want) {
			t.Error("missing", want, tty.String())
		}
	}
	current = saved
	current.Lock = "b"
	tty = &terminal{Reader: strings.NewReader("\n")}
	if err := approveTarget(tty, broker.TargetReview{Current: current, Saved: &saved}); policy.Code(err) != "policy" || !strings.Contains(tty.String(), "checksums or version limits") {
		t.Error(err, tty.String())
	}
	tty = &terminal{Reader: strings.NewReader("n\n")}
	if err := approveTarget(tty, broker.TargetReview{Current: saved}); policy.Code(err) != "policy" || !strings.Contains(tty.String(), "new to Permit") || strings.Contains(tty.String(), "was ") {
		t.Error(err, tty.String())
	}
}
