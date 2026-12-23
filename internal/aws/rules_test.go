package aws

import (
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/policy"
)

// A reviewer can run the shipped examples without credentials. Each rule
// must document the same grammar and projection as the executable read.
func TestBuiltInReadExamples(t *testing.T) {
	s := testScope
	snap := s.Rules("checkout")
	if !snap.Valid() || len(snap.Rules) != len(operations)+1 {
		t.Fatalf("invalid catalog (%d rules)", len(snap.Rules))
	}
	for _, rule := range snap.Rules {
		t.Run(rule.ID, func(t *testing.T) {
			read, d := s.Compile(strings.Fields(rule.Example)[1:], "checkout")
			if !d.Valid() || d.Ref != rule.Ref || d.Effect != policy.Allow || read.Operation.Key != rule.Action {
				t.Fatalf("example %q produced %+v", rule.Example, d)
			}
			if len(rule.Fields) == 0 || !slices.Equal(rule.Requires, read.Operation.Actions()) {
				t.Fatal("missing response fields or IAM actions")
			}
			for _, name := range rule.Names {
				if !slices.Contains(rule.Fields, name) {
					t.Errorf("evidence path %q outside projection", name)
				}
			}
			blocked, refusal := s.Compile(strings.Fields(rule.Blocked)[1:], "session")
			if !refusal.Valid() || refusal.ErrorValue() == nil || refusal.Ref != rule.Ref || blocked.Command != nil || len(blocked.Requested) != 0 {
				t.Fatalf("blocked example %q produced %+v and %+v", rule.Blocked, refusal, blocked)
			}
		})
	}
}

func TestEffectiveAWSRules(t *testing.T) {
	s := testScope
	s.Preset = ""
	const global = "aws.iam.list-roles"
	const list = "aws.ecs.list-services"
	const summary = "aws.ecs.service-status"
	for _, tt := range []struct {
		preset, cluster, deny string
		id                    string
		allowed               bool
	}{
		{"", "demo", "", global, false},
		{Diagnostics, "demo", "", list, true},
		{Metadata, "demo", "", global, true},
		{Metadata, "demo", global, global, false},
		{Metadata, "demo", list, summary, false},
		{Diagnostics, "demo", "aws.ecs.describe-services", summary, false},
		{Diagnostics, "demo", summary, list, true},
		{Diagnostics, "", "", summary, false},
		{Diagnostics, "", "", "aws.ecs.list-clusters", true},
	} {
		s.Preset, s.Cluster, s.Deny = tt.preset, tt.cluster, tt.deny
		if err := s.ValidateLocal(); err != nil {
			t.Fatalf("%+v %v", tt, err)
		}
		snap := s.Rules("session")
		_, allowed := snap.Lookup(tt.id)
		action := strings.Replace(strings.TrimPrefix(tt.id, "aws."), ".", " ", 1)
		args := strings.Fields(action)
		if strings.HasPrefix(action, "ecs ") && action != "ecs list-clusters" {
			args = append(args, "--cluster", "demo")
		}
		_, d := s.Compile(args, "session")
		if !snap.Valid() || !d.Valid() || allowed != tt.allowed || (d.Effect == policy.Allow) != allowed {
			t.Errorf("%+v listed=%v decision=%+v", tt, allowed, d)
		}
	}
	for _, bad := range []string{"aws.iam.*", list + "," + list, "unknown", list + ","} {
		s.Deny = bad
		_, d := s.Compile([]string{"ecs", "list-clusters"}, "session")
		if s.ValidateLocal() == nil || len(s.Reads()) > 0 || d.Effect == policy.Allow {
			t.Errorf("invalid exclusions enabled access %q", bad)
		}
	}
}

func TestInstalledCatalogCannotBeChangedByReader(t *testing.T) {
	s := testScope
	a := s.Rules("checkout")
	digest := a.Digest()
	if digest != s.Rules("session").Digest() {
		t.Fatal("redacted session view lost policy identity")
	}
	r, _ := a.Lookup("aws.ecs.describe-services")
	r.Fields[0], r.Options[0].Name, r.Names[0] = "secret", "debug", "secret"
	op, _ := Lookup(SummaryKey)
	op.Fields[0] = "secret"
	if digest != s.Rules("checkout").Digest() {
		t.Fatal("consumer changed a built-in rule")
	}
}

func TestApprovedResourceNamesOnly(t *testing.T) {
	s := testScope
	read, decision := s.Compile(strings.Fields("ecs describe-services --cluster demo --services api worker --output json"), "session")
	if decision.ErrorValue() != nil || !slices.Equal(read.Requested, []policy.Resource{
		{Kind: "cluster", Name: "demo"}, {Kind: "services", Name: "api"}, {Kind: "services", Name: "worker"},
	}) {
		t.Fatal(read.Requested, decision)
	}
	for _, tc := range []struct{ action, raw, want string }{
		{"ecs describe-services", `{"services":[{"serviceName":"api","status":"secret","events":"secret"},{"serviceName":"api"}],"failures":[{"reason":"secret"}]}`, "api"},
		{"ecs list-services", `{"serviceArns":["arn:aws:ecs:eu-central-1:000000000000:service/demo/api","arn:aws:ecs:eu-central-1:111111111111:service/demo/foreign","arn:aws:sns:eu-central-1:000000000000:wrong","arn:aws:ecs:eu-central-1:000000000000:task/demo/wrong"]}`, "demo/api"},
		{"sqs list-queues", `{"QueueUrls":["https://sqs.eu-central-1.amazonaws.com/000000000000/jobs","https://example.com/hidden"]}`, "jobs"},
		{"logs describe-log-groups", `{"logGroups":[{"logGroupName":"/aws/lambda/api","storedBytes":100},{"logGroupName":"control\nline"}]}`, "/aws/lambda/api"},
		{"sts get-caller-identity", `{"Account":"000000000000","UserId":"secret"}`, ""},
	} {
		op, ok := Lookup(tc.action)
		if !ok {
			t.Fatal(tc.action)
		}
		projected, err := op.Project([]byte(tc.raw))
		if err != nil {
			t.Fatal(tc.action, err)
		}
		names := s.Returned(op, projected)
		if tc.want == "" && len(names) == 0 {
			continue
		}
		if len(names) != 1 || names[0].Name != tc.want {
			t.Errorf("%s %+v", tc.action, names)
		}
	}
}
