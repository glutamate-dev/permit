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
	changes := Grants{AWS: &s, Kubernetes: &k, Changes: true}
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
		{Grants{Database: &db}, []string{"redshift", "query", "SELECT country FROM reports.orders WHERE country = 'private'"}, policy.Allow, "reports.orders"},
		{Grants{Database: &mysql}, []string{"mysql", "query", "SELECT country FROM orders WHERE country = 'private'"}, policy.Allow, "reports.orders"},
		{Grants{Database: &mysql}, []string{"mysql", "query", "SELECT password FROM private"}, policy.Deny, ""},
		{Grants{Git: &repo}, []string{"git", "scope"}, policy.Allow, ""},
		{changes, []string{"changes", "propose", "ecs worker desired=0\nkube api replicas=3"}, policy.Review, ""},
		{changes, strings.Fields("aws ecs update-service --service private"), policy.Deny, ""},
		{changes, strings.Fields("aws ecs list-clusters"), policy.Deny, ""},
		{changes, strings.Fields("changes approve private"), policy.Deny, ""},
		{changes, strings.Fields("changes private"), policy.Deny, ""},
		{Grants{Kubernetes: &k, Changes: true}, []string{"changes", "propose", "ecs private restart"}, policy.Deny, ""},
	}
	for _, tc := range tests {
		t.Run(tc.args[0]+"-"+tc.args[1], func(t *testing.T) {
			preview := Explain(tc.g.Preview(tc.args, "session"))
			cmd := tc.args
			if tc.args[0] == "aws" {
				cmd = cmd[1:]
			}
			r := tc.g.Compile(cmd, "session")
			if !reflect.DeepEqual(preview.Decision, r.Decision) || preview.Effect != tc.effect || !preview.ValidReply(ActionName(cmd)) {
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
	for _, g := range []Grants{{}, {Changes: true}, {Git: &repo, AWS: &s}, {Database: &db}, {AWS: &s, Kubernetes: &k}, {Kubernetes: &kube.Grant{Namespace: "shop"}}} {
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
