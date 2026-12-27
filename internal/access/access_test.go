package access

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/git"
	"github.com/glutamate-dev/permit/internal/kube"
	"github.com/glutamate-dev/permit/internal/policy"
)

func testGrants() (aws.Scope, kube.Grant, database.Grant, git.Grant) {
	created := time.Unix(1, 0).UTC()
	s := aws.Scope{Account: "012345678912", RoleID: "AROA12345678901234567", Cluster: "demo", Region: "us-east-1", Profile: "private"}
	k := kube.Grant{Name: "work", Namespace: "shop", Context: "private", Created: created, Fingerprint: strings.Repeat("a", 64), ConfigFiles: []string{"/private/kubeconfig"}}
	db := database.Grant{Name: "orders", Created: created, AWS: s, Cluster: "reporting", Database: "reports", DBUser: "reader",
		Namespace: "arn:aws:redshift:us-east-1:012345678912:namespace:00000000-0000-0000-0000-000000000000",
		Views:     database.Views{"reports.orders": {"country", "amount"}}}
	db.AWS.Cluster = ""
	repo := git.Grant{Name: "code", Created: created, Remote: "origin", URL: "https://example.test/private.git", Workspace: "/private/repo", Branches: []string{"agent/*"}, Author: "private", Email: "private@example.test"}
	return s, k, db, repo
}

func TestExplainAndDispatchShareDecisions(t *testing.T) {
	s, k, db, repo := testGrants()
	mysql := db
	mysql.MySQL = &database.MySQLTarget{ResourceID: "cluster-ABCDE"}
	mysql.Namespace = ""
	changes := Grants{AWS: &s, Kubernetes: &k, ChangeKube: true, ChangeECS: "demo"}
	tests := []struct {
		g      Grants
		args   []string
		effect policy.Effect
		name   string
	}{
		{Grants{AWS: &s}, strings.Fields("aws ecs list-services --cluster demo"), policy.Allow, "demo"},
		{Grants{AWS: &s}, strings.Fields("aws ecs update-service --service private"), policy.Deny, ""},
		{Grants{Kubernetes: &k}, strings.Fields("kubectl get pod/api"), policy.Allow, "shop/api"},
		{Grants{Kubernetes: &k}, strings.Fields("kubectl get pods --namespace private"), policy.Deny, ""},
		{Grants{Kubernetes: &k}, strings.Fields("kubectl logs private"), policy.Deny, ""},
		{Grants{Redshift: &db}, []string{"redshift", "query", "SELECT country FROM reports.orders WHERE country = 'private'"}, policy.Allow, "reports.orders"},
		{Grants{MySQL: &mysql}, []string{"mysql", "query", "SELECT country FROM orders WHERE country = 'private'"}, policy.Allow, "reports.orders"},
		{Grants{MySQL: &mysql}, []string{"mysql", "query", "SELECT password FROM private"}, policy.Deny, ""},
		{Grants{Git: &repo}, []string{"git", "scope"}, policy.Allow, ""},
		{changes, []string{"changes", "propose", "ecs worker desired=0\nkube api replicas=3"}, policy.Review, ""},
		{changes, strings.Fields("aws ecs update-service --service private"), policy.Deny, ""},
		{changes, strings.Fields("aws ecs list-clusters"), policy.Allow, ""},
		{changes, strings.Fields("changes approve private"), policy.Deny, ""},
		{changes, strings.Fields("changes private"), policy.Deny, ""},
		{Grants{Kubernetes: &k, ChangeKube: true}, []string{"changes", "propose", "ecs private restart"}, policy.Deny, ""},
	}
	for _, tc := range tests {
		t.Run(tc.args[0]+"-"+tc.args[1], func(t *testing.T) {
			preview := Explain(tc.g.Preview(tc.args, "session"))
			r := tc.g.Compile(tc.args, "session")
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
			for _, private := range []string{"private", "SELECT", s.Account, s.RoleID} {
				if strings.Contains(string(data), private) {
					t.Fatal("private preview", string(data))
				}
			}
			if tc.effect == policy.Review && (!slices.Contains(preview.Requires, "confirm_scale_to_zero") || !slices.Contains(preview.Requires, "host_approval") || len(preview.Strategies) != 4) {
				t.Fatal(preview)
			}
		})
	}
}

func TestAuthorityRequiresAnExplicitValidBinding(t *testing.T) {
	s, k, db, repo := testGrants()
	db.Namespace = ""
	for _, g := range []Grants{{}, {ChangeKube: true}, {ChangeECS: "demo"}, {Kubernetes: &k, ChangeECS: "demo"}, {AWS: &s, ChangeECS: "other"}, {Git: &repo, Redshift: &db}, {MySQL: &db}, {Kubernetes: &kube.Grant{Namespace: "shop"}}} {
		if len(g.Rules("session").Rules) != 0 || g.Compile([]string{"kubectl", "get", "pods"}, "session").Decision.ErrorValue() == nil {
			t.Fatalf("unbound or ambiguous grant advertised access %+v", g)
		}
	}
}

func TestGitPushPreviewUsesSameBranchPermission(t *testing.T) {
	_, _, _, repo := testGrants()
	g := Grants{Git: &repo}
	for _, branch := range []string{"agent/docs", "main", "agent/../private"} {
		preview := g.Preview([]string{"git", "push", "origin", branch}, "session")
		live := g.Compile([]string{"git", "push", "origin", repo.Workspace + "/.git", branch, strings.Repeat("1", 40)}, "session")
		if !reflect.DeepEqual(preview.Decision, live.Decision) || (live.Decision.Effect == policy.Allow) != (branch == "agent/docs") || preview.Git != nil {
			t.Fatal(branch, preview.Decision, live.Decision)
		}
	}
}

// Saved approvals and history compare digests. One provider must produce
// the same snapshot as before sessions could combine them.
func TestSingleProviderSnapshotIsUnchanged(t *testing.T) {
	s, k, db, repo := testGrants()
	for _, tc := range []struct {
		g    Grants
		want policy.Snapshot
	}{
		{Grants{AWS: &s}, s.Rules("session")}, {Grants{Kubernetes: &k}, k.Rules("session")},
		{Grants{Redshift: &db}, db.Rules("session")}, {Grants{Git: &repo}, repo.Rules("session")},
	} {
		if got := tc.g.Rules("session"); got.Digest() != tc.want.Digest() || got.Scope != tc.want.Scope || got.Scopes != nil {
			t.Fatal(got)
		}
	}
	// Pinned from the build before combined sessions.
	if got := k.Rules("session").Digest(); got != "2659e37945125ab9434aab09fd1d12f97d314f5e2dfd490050c9c0a23a1ae70f" {
		t.Fatal(got)
	}
}

func TestCombinedProvidersKeepSeparateScopes(t *testing.T) {
	s, k, db, repo := testGrants()
	s.Preset = aws.Metadata
	g := Grants{AWS: &s, Kubernetes: &k, Redshift: &db, Git: &repo, ChangeKube: true, ChangeECS: "demo"}
	snap := g.Rules("session")
	if !snap.Valid() || snap.ScopeOf("kubectl").Grant != "work" || snap.ScopeOf("git").Grant != "code" || snap.ScopeOf("redshift").Database != "reports" {
		t.Fatal(snap.Scopes)
	}
	// An AWS service shares its name with the database provider.
	inventory := g.Compile(strings.Fields("aws redshift describe-clusters"), "session")
	query := g.Compile([]string{"redshift", "query", "SELECT country FROM reports.orders"}, "session")
	if inventory.AWS == nil || inventory.Decision.Effect != policy.Allow || query.Query == nil || query.Decision.Effect != policy.Allow {
		t.Fatal(inventory.Decision, query.Decision)
	}
	if r := g.Compile(strings.Fields("ecs list-services --cluster demo"), "session"); r.Decision.Effect != policy.Deny {
		t.Fatal("accepted a request without a provider", r.Decision)
	}
	g.Off = []string{"git.push", "kube.get"}
	off := g.Rules("session")
	if !off.Valid() || off.Digest() == snap.Digest() || !slices.Equal(off.Excluded, []string{"git.push", "kube.get"}) {
		t.Fatal(off.Excluded)
	}
	for args, want := range map[string]policy.Effect{"kubectl get pods": policy.Deny, "kubectl describe pod/api": policy.Allow, "git push origin agent/docs": policy.Deny, "git fetch": policy.Allow} {
		if r := g.Preview(strings.Fields(args), "session"); r.Decision.Effect != want {
			t.Fatal(args, r.Decision)
		}
	}
	g = Grants{ChangeStatus: true, Unavailable: map[string]string{"kubectl": "Grant changed"}}
	status := g.Compile([]string{"changes", "status", "cs-aaaaaaaaaaaaaaaa"}, "session")
	if status.ChangeID == "" || g.Compile([]string{"changes", "propose", "kube api restart"}, "session").Decision.Effect != policy.Deny {
		t.Fatal(status.Decision)
	}
	if d := g.Compile(strings.Fields("kubectl get pods"), "session").Decision; d.Reason != "Grant changed" || d.Condition != "grant.changed" || !d.Valid() {
		t.Fatal(d)
	}
}
