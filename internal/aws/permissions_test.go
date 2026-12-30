package aws

import (
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/policy"
)

func TestScopeWithin(t *testing.T) {
	s := Scope{Profile: "dev", Region: "us-east-1", Account: "123456789012", Cluster: "*", RoleID: "AROA12345678901234567", Deny: "aws.iam.list-roles"}
	if !s.Within(s) {
		t.Fatal("rejected identical scope")
	}
	narrow := s
	narrow.Cluster = "staging"
	narrow.Deny += ",aws.ecs.list-services"
	if !narrow.Within(s) || s.Within(narrow) {
		t.Fatal("wrong subset relation")
	}
	list := narrow
	list.Cluster = ""
	if !list.Within(narrow) || narrow.Within(list) {
		t.Fatal("listing-only boundary")
	}
	off := s
	off.Deny += "," + ReadsID
	if !off.Within(s) || s.Within(off) {
		t.Fatal("reads switched off")
	}
	for _, change := range []func(*Scope){
		func(c *Scope) { c.Profile = "other" },
		func(c *Scope) { c.Region = "eu-west-1" },
		func(c *Scope) { c.Account = "123456789013" },
		func(c *Scope) { c.RoleID = "" },
		func(c *Scope) { c.Deny = "aws.ecs.list-services" },
		func(c *Scope) { c.Deny += ",unknown" },
	} {
		candidate := narrow
		change(&candidate)
		if candidate.Within(s) {
			t.Fatalf("accepted modified scope %+v", candidate)
		}
	}
}

// Every rule documents itself with a working example and a refused one.
func TestRuleExamples(t *testing.T) {
	for _, cluster := range []string{"*", "demo"} {
		s := scope
		s.Cluster = cluster
		snap := s.Rules("checkout")
		if !snap.Valid() || len(snap.Rules) != 3 {
			t.Fatalf("%s: %+v", cluster, snap)
		}
		for _, rule := range snap.Rules {
			r, d := s.Compile(strings.Fields(rule.Example)[1:], "checkout")
			if !d.Valid() || d.Ref != rule.Ref || d.Effect != policy.Allow || !rule.Covers(d.Action) || r.Command == nil {
				t.Errorf("example %q produced %+v", rule.Example, d)
			}
			r, d = s.Compile(strings.Fields(rule.Blocked)[1:], "session")
			if !d.Valid() || d.ErrorValue() == nil || r.Command != nil || r.Requested != nil {
				t.Errorf("blocked example %q produced %+v", rule.Blocked, d)
			}
			if len(rule.Fields) == 0 || len(rule.Requires) == 0 {
				t.Error("undocumented", rule.ID)
			}
		}
	}
	if scope.Rules("checkout").Digest() != scope.Rules("session").Digest() {
		t.Error("the redacted session view lost its identity")
	}
}

func TestExclusions(t *testing.T) {
	const list, summary, roles = "aws.ecs.list-services", "aws.ecs.service-status", "aws.iam.list-roles"
	for _, tt := range []struct {
		cluster, deny, id string
		allowed           bool
	}{
		{"demo", "", roles, true}, {"demo", roles, roles, false}, {"demo", roles, list, true},
		{"demo", list, summary, false}, {"demo", "aws.ecs.describe-services", summary, false}, {"demo", summary, list, true},
		{"", "", summary, false}, {"", "", list, false}, {"", "", "aws.ecs.list-clusters", true}, {"", "", roles, true},
		{"demo", ReadsID, roles, false}, {"demo", ReadsID, summary, false}, {"demo", ReadsID, "aws.sts.get-caller-identity", true},
		{"demo", "aws.sts.get-caller-identity", "aws.sts.get-caller-identity", false},
	} {
		s := scope
		s.Cluster, s.Deny = tt.cluster, tt.deny
		args := strings.Fields(strings.Replace(strings.TrimPrefix(tt.id, "aws."), ".", " ", 1))
		if tt.id == list || tt.id == summary {
			args = append(args, "--cluster", "demo")
		}
		_, d := s.Compile(args, "session")
		if snap := s.Rules("session"); !snap.Valid() || !d.Valid() || (d.Effect == policy.Allow) != tt.allowed || s.Excludes(tt.id) == tt.allowed || !tt.allowed && d.Code != "scope" {
			t.Errorf("%+v decision=%+v", tt, d)
		}
		if _, listed := s.Rules("session").Lookup(tt.id); listed && !tt.allowed {
			t.Errorf("%+v is still listed", tt)
		}
	}
	for _, bad := range []string{"aws.iam.*", list + "," + list, "unknown", list + ",", "aws.rds.delete-db-instance", "aws.ssm.get-parameter", "aws.ecs.wait",
		"aws.hidden.hidden", "aws.rds", "aws.", "aws.s3.ls", "aws.iam.list-roles.x"} {
		s := scope
		s.Deny = bad
		if _, d := s.Compile([]string{"ecs", "list-clusters"}, "session"); s.ValidateLocal() == nil || len(s.Reads()) > 0 || len(s.Rules("session").Rules) > 0 || d.Effect == policy.Allow {
			t.Errorf("invalid exclusions enabled access %q", bad)
		}
	}
	s := scope.Without([]string{roles, "changes.propose", roles})
	if s.Deny != roles || s.Including(roles).Deny != "" {
		t.Error(s)
	}
}

// Help and the console offer exactly what Compile would accept.
func TestListedReads(t *testing.T) {
	reads := scope.Reads()
	if len(reads) < 8000 || reads[0] != SummaryKey || reads[1] != IdentityKey || !slices.IsSorted(reads[2:]) || len(slices.Compact(slices.Clone(reads))) != len(reads) {
		t.Fatal(len(reads), reads[:3])
	}
	for _, key := range reads {
		if permitted(strings.Fields(key)) != nil || !KnownAction(key) || !Excludable(ruleID(key)) || !strings.HasPrefix(Syntax(key), key) {
			t.Error(key)
		}
	}
	s := scope
	s.Cluster, s.Deny = "demo", "aws.iam.list-roles"
	limited := s.Reads()
	for key, want := range map[string]bool{"iam list-roles": false, "iam list-users": true, "ecs describe-services": true, "ecs describe-daemon": false, "ecs list-clusters": true, "ecs delete-service": false} {
		if slices.Contains(limited, key) != want {
			t.Error(key)
		}
	}
}

// A new ECS read has to be placed on one side of the cluster limit.
func TestECSReadsAreSorted(t *testing.T) {
	s := scope
	s.Cluster = "demo"
	var refused []string
	for _, key := range commands.Reads("ecs") {
		if s.Restriction(key) != nil {
			refused = append(refused, strings.TrimPrefix(key, "ecs "))
		}
	}
	want := strings.Fields(`describe-daemon describe-daemon-deployments describe-daemon-revisions describe-daemon-task-definition describe-express-gateway-service
		describe-gateway describe-gateway-resources describe-gateway-route describe-service-deployments describe-service-revisions list-account-settings
		list-daemon-deployments list-daemon-task-definitions list-gateways list-services-by-namespace list-tags-for-resource`)
	if !slices.Equal(refused, want) {
		t.Error("review which ECS reads can be limited to one cluster", refused)
	}
	for _, key := range accountWide {
		if permitted(strings.Fields(key)) != nil {
			t.Error("unknown", key)
		}
	}
}
