package access

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/policy"
)

func testScope() aws.Scope {
	return aws.Scope{Account: "012345678912", RoleID: "AROA12345678901234567", Cluster: "demo", Region: "us-east-1", Profile: "private"}
}

func TestExplainAndDispatchShareDecisions(t *testing.T) {
	s := testScope()
	reads := Grants{AWS: &s}
	proposals := Grants{AWS: &s, ChangeECS: "demo"}
	for _, tc := range []struct {
		g      Grants
		args   []string
		effect policy.Effect
		name   string
	}{
		{reads, strings.Fields("aws ecs list-services --cluster demo"), policy.Allow, "demo"},
		{reads, strings.Fields("aws ecs update-service --service private"), policy.Deny, ""},
		{reads, []string{"changes", "propose", "ecs private restart"}, policy.Deny, ""},
		{proposals, []string{"changes", "propose", "ecs worker desired=0\necs api desired=3"}, policy.Review, ""},
		{proposals, strings.Fields("aws ecs update-service --service private"), policy.Deny, ""},
		{proposals, strings.Fields("aws ecs list-clusters"), policy.Allow, ""},
		{proposals, strings.Fields("changes approve private"), policy.Deny, ""},
		{proposals, strings.Fields("changes private"), policy.Deny, ""},
		{proposals, strings.Fields("kubectl get private"), policy.Deny, ""},
		{proposals, strings.Fields("ecs list-services --cluster demo"), policy.Deny, ""},
	} {
		t.Run(tc.args[0]+"-"+tc.args[1], func(t *testing.T) {
			r := tc.g.Compile(tc.args, "session")
			preview := Explain(r)
			if !reflect.DeepEqual(preview.Decision, r.Decision) || preview.Effect != tc.effect || !preview.ValidReply(ActionName(tc.args)) {
				t.Fatalf("preview %+v live %+v", preview, r.Decision)
			}
			snapshot := tc.g.Rules("session")
			if !snapshot.Valid() {
				t.Fatal("invalid snapshot", snapshot)
			}
			if r.Decision.ErrorValue() == nil {
				rule, ok := snapshot.Lookup(r.Decision.ID)
				if !ok || rule.Ref != r.Decision.Ref || rule.Effect != tc.effect {
					t.Fatal("decision absent from effective snapshot")
				}
			}
			if tc.name != "" && (len(r.Requested) != 1 || r.Requested[0].Name != tc.name) || tc.name == "" && len(r.Requested) != 0 {
				t.Fatal(r.Requested)
			}
			data, _ := json.Marshal(preview)
			for _, private := range []string{"private", s.Account, s.RoleID} {
				if strings.Contains(string(data), private) {
					t.Fatal("private preview", string(data))
				}
			}
			if tc.effect == policy.Review && (!slices.Contains(preview.Requires, "confirm_scale_to_zero") || !slices.Contains(preview.Requires, "host_approval") || len(preview.Strategies) != 2) {
				t.Fatal(preview)
			}
		})
	}
}

func TestAuthorityRequiresAnExplicitValidBinding(t *testing.T) {
	s := testScope()
	unpinned := s
	unpinned.RoleID = ""
	incomplete := aws.Scope{Cluster: "demo"}
	for _, g := range []Grants{{}, {ChangeECS: "demo"}, {AWS: &incomplete}, {AWS: &s, ChangeECS: "other"}, {AWS: &unpinned, ChangeECS: "demo"}} {
		if len(g.Rules("session").Rules) != 0 || g.Compile(strings.Fields("aws ecs list-clusters"), "session").Decision.ErrorValue() == nil {
			t.Fatalf("unbound or ambiguous access advertised %+v", g)
		}
	}
}

// Saved approvals and history compare digests, so reads alone must produce
// exactly the snapshot of their scope.
func TestReadSnapshotMatchesScope(t *testing.T) {
	s := testScope()
	want := s.Rules("session")
	if got := (Grants{AWS: &s}).Rules("session"); got.Digest() != want.Digest() || got.Scope != want.Scope || got.Scopes != nil {
		t.Fatal(got)
	}
}

func TestSwitchesRemoveOnlyTheirRules(t *testing.T) {
	s := testScope()
	g := Grants{AWS: &s, ChangeECS: "demo"}
	snap := g.Rules("session")
	if !snap.Valid() || snap.ScopeOf("aws").Region != s.Region || snap.ScopeOf("changes").Cluster != "demo" {
		t.Fatal(snap.Scopes)
	}
	g.Off = []string{"aws.ecs.list-tasks", "changes.propose"}
	off := g.Rules("session")
	if !off.Valid() || off.Digest() == snap.Digest() || !slices.Equal(off.Excluded, g.Off) {
		t.Fatal(off.Excluded)
	}
	for _, tc := range []struct {
		args []string
		want policy.Effect
	}{
		{strings.Fields("aws ecs list-tasks --cluster demo"), policy.Deny},
		{strings.Fields("aws ecs list-services --cluster demo"), policy.Allow},
		{strings.Fields("aws iam list-roles"), policy.Allow},
		{[]string{"changes", "propose", "ecs api restart"}, policy.Deny},
		{strings.Fields("changes scope"), policy.Allow},
	} {
		if r := g.Compile(tc.args, "session"); r.Decision.Effect != tc.want {
			t.Fatal(tc.args, r.Decision)
		}
	}
}

func TestExplanationNamesWhatHistoryKeeps(t *testing.T) {
	s := testScope()
	for line, want := range map[string]string{
		"aws ecs describe-services --cluster demo --services a": "cluster services services.serviceName",
		"aws rds describe-db-snapshots":                         "",
		"aws rds delete-db-instance":                            "",
	} {
		if e := Explain((Grants{AWS: &s}).Compile(strings.Fields(line), "session")); strings.Join(e.Names, " ") != want {
			t.Error(line, e.Names)
		}
	}
}

// Switching off a read that proposals need must not leave them behind.
func TestSwitchedOffReadsStopProposals(t *testing.T) {
	s := testScope()
	for _, id := range []string{aws.ReadsID, "aws.ecs.describe-services"} {
		g := Grants{AWS: &s, ChangeECS: "demo", Off: []string{id}}
		if r := g.Compile([]string{"changes", "propose", "ecs api restart"}, "session"); r.Decision.Effect != policy.Deny || len(g.Rules("session").Rules) != 0 {
			t.Error(id, r.Decision)
		}
		g.ChangeECS = ""
		if r := g.Compile(strings.Fields("aws ecs describe-services --cluster demo --services a"), "session"); r.Decision.Effect != policy.Deny {
			t.Error(id, r.Decision)
		}
	}
}

func TestUnavailableAccessKeepsStatusAndStatesWhy(t *testing.T) {
	g := Grants{ChangeStatus: true, Unavailable: map[string]string{"aws": "Scope changed"}}
	status := g.Compile([]string{"changes", "status", "cs-aaaaaaaaaaaaaaaa"}, "session")
	if status.ChangeID == "" || g.Compile([]string{"changes", "propose", "ecs api restart"}, "session").Decision.Effect != policy.Deny {
		t.Fatal(status.Decision)
	}
	if d := g.Compile(strings.Fields("aws ecs list-clusters"), "session").Decision; d.Reason != "Scope changed" || d.Condition != "access.unavailable" || !d.Valid() {
		t.Fatal(d)
	}
}
