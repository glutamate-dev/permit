package kube

import (
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/policy"
)

func TestPodLogEvidenceContainsOnlyApprovedTargets(t *testing.T) {
	g := Grant{Name: "web", Namespace: "shop", Logs: true}
	cmd := strings.Fields("kubectl logs api -c backend --tail 10")
	req, d := g.Compile(cmd, "session")
	want := []policy.Resource{{Kind: "pods", Name: "shop/api"}, {Kind: "container", Name: "shop/api/backend"}}
	if d.Effect != policy.Allow || !slices.Equal(req.Requested(), want) {
		t.Fatal(d, req.Requested())
	}
	projected, err := req.Project([]byte(`{"items":[{"metadata":{"namespace":"shop","name":"private"}}]}`))
	if err != nil || len(req.Returned(projected)) != 0 {
		t.Fatal("log content interpreted as names", err)
	}
	g.Logs = false
	if req, d = g.Compile(cmd, "session"); d.Effect != policy.Deny || len(req.Requested()) != 0 || req.Path != "" {
		t.Fatal(d, req)
	}
}

func TestListNamesComeFromProjectedNamespace(t *testing.T) {
	g := Grant{Name: "web", Namespace: "shop"}
	req, d := g.Compile(strings.Fields("kubectl get deployments"), "session")
	if d.Effect != policy.Allow || len(req.Requested()) != 0 {
		t.Fatal(d)
	}
	raw := `{"kind":"DeploymentList","apiVersion":"apps/v1","items":[{"metadata":{"namespace":"shop","name":"api","annotations":{"debug":"private"}}},{"metadata":{"namespace":"shop","name":"worker"}}]}`
	result, err := req.Project([]byte(raw))
	want := []policy.Resource{{Kind: "deployments", Name: "shop/api"}, {Kind: "deployments", Name: "shop/worker"}}
	if err != nil || !slices.Equal(req.Returned(result), want) || strings.Contains(string(result), "private") {
		t.Fatal(string(result), err)
	}
	if _, err = req.Project([]byte(strings.Replace(raw, "shop", "other", 1))); err == nil {
		t.Fatal("out-of-scope list accepted")
	}
}
