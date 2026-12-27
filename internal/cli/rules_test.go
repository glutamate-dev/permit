package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/cli/proxy"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/kube"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestRulesOfflineEffectiveAndDiff(t *testing.T) {
	t.Setenv("PERMIT_SESSION", "")
	t.Setenv("PATH", t.TempDir())
	var out bytes.Buffer
	if err := Rules(strings.Fields("--preset ecs-diagnostics --cluster demo --deny aws.ecs.list-services --json"), &out); err != nil {
		t.Fatal(err)
	}
	var result struct {
		policy.Snapshot
		Digest string `json:"digest"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || !result.Valid() || result.Digest != result.Snapshot.Digest() {
		t.Fatal(err)
	}
	if _, ok := result.Lookup("aws.ecs.service-status"); ok {
		t.Fatal("disabled dependency ignored")
	}
	if _, ok := result.Lookup("aws.ecs.describe-services"); !ok {
		t.Fatal("permitted operation missing")
	}
	for _, bad := range []string{"--preset unlimited", "--deny aws.ecs.describe-services", "--preset aws-metadata --diff", "--preset ecs-diagnostics --deny aws.ecs.*"} {
		if err := Rules(strings.Fields(bad), io.Discard); policy.Code(err) != "usage" {
			t.Fatal(bad, err)
		}
	}
	s := testfixture.Scope
	s.RoleID = "AROA12345678901234567"
	home := t.TempDir()
	cwd := testfixture.SaveScope(t, home, s)
	out.Reset()
	if err := hostRules(home, cwd, "", "", true, true, &out); err != nil || !strings.Contains(out.String(), `"changed":false`) {
		t.Fatal(out.String(), err)
	}
	previous := s
	previous.Preset = aws.Diagnostics
	view := settings.Review{Accepted: previous.Rules("checkout"), Current: s.Rules("checkout")}
	out.Reset()
	if err := printDiff(&out, view, false); err != nil || !strings.Contains(out.String(), "+ aws.iam.list-roles v1") || strings.Contains(out.String(), s.RoleID) {
		t.Fatal("unreviewable diff", err)
	}
	// Excluding a rule outside the preset can change the operator's
	// constraints without changing the list of effective operations.
	previous.Deny = "aws.iam.list-roles"
	view.Accepted = previous.Rules("checkout")
	previous.Deny = "aws.sqs.list-queues"
	view.Current = previous.Rules("checkout")
	out.Reset()
	if err := printDiff(&out, view, false); err != nil || !strings.Contains(out.String(), "- Disabled · aws.iam.list-roles") || !strings.Contains(out.String(), "+ Disabled · aws.sqs.list-queues") {
		t.Fatal("missing exclusion diff", out.String(), err)
	}
	if _, err := os.Stat(settings.Dir(home) + "/history"); !os.IsNotExist(err) {
		t.Fatal("listing opened history", err)
	}
}

func TestRulesAndChangeExplanationInsideSession(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PERMIT_SESSION", dir)
	s := testfixture.Scope
	s.RoleID = "AROA12345678901234567"
	k := kube.Grant{Name: "work", Namespace: "shop", Context: "private", Created: time.Now().UTC(), Fingerprint: strings.Repeat("a", 64), ConfigFiles: []string{"/private/kubeconfig"}}
	g := access.Grants{AWS: &s, Kubernetes: &k, ChangeKube: true, ChangeECS: "demo"}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	handler := ipc.Handler(func(args []string) ipc.Reply {
		var data []byte
		switch args[0] {
		case "rules":
			data, _ = json.Marshal(g.Rules("session"))
		case "explain":
			data, _ = json.Marshal(access.Explain(g.Preview(args[1:], "session")))
		default:
			t.Error("live request during preview", args)
		}
		return ipc.Reply{Data: data}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); handler.Serve(ctx, root) }()
	defer func() { cancel(); <-done }()
	var out bytes.Buffer
	if err := Rules(nil, &out); err != nil || !strings.Contains(out.String(), "kube.deployment") || !strings.Contains(out.String(), g.Rules("session").Digest()) || strings.Contains(out.String(), "private") {
		t.Fatal(err, out.String())
	}
	for _, flags := range [][]string{{"--preset", aws.Metadata}, {"--cluster="}, {"--grant="}, {"--diff=false"}} {
		if err := Rules(flags, io.Discard); !errors.Is(err, policy.ErrDenied) {
			t.Fatal(flags, err)
		}
	}
	out.Reset()
	if err := Explain(strings.Fields("--json aws ecs update-service"), &out); policy.Code(err) != "policy" ||
		!strings.Contains(out.String(), "ecs update-service") || !strings.Contains(out.String(), g.Rules("session").Digest()) {
		t.Fatal("missing decision for an unsupported operation", err, out.String())
	}
	out.Reset()
	if err := ExplainInput([]string{"--json", "changes", "propose"}, strings.NewReader("kube api replicas=0\necs worker restart\n"), &out); err != nil {
		t.Fatal(err)
	}
	var e access.Explanation
	if err := json.Unmarshal(out.Bytes(), &e); err != nil || e.Effect != policy.Review || !e.Offline || len(e.Strategies) != 4 || e.Scope.Namespace != "shop" || e.Scope.Cluster != "demo" || strings.Contains(out.String(), "worker") {
		t.Fatal(err, out.String())
	}
	out.Reset()
	if err := Explain(strings.Fields("kubectl logs hidden"), &out); policy.Code(err) != "scope" || strings.Contains(out.String(), "hidden") {
		t.Fatal(out.String(), err)
	}
}

func TestStatusFiltersByRequest(t *testing.T) {
	home := t.TempDir()
	j := testfixture.Journal(t, home)
	b := broker.NewAWS(testfixture.Scope, testfixture.Read)
	for _, s := range []string{"ecs list-clusters", "ecs describe-services --cluster demo --services api"} {
		if _, err := b.Tracked(strings.Fields(s), j); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.Close(false); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := statusAt(home, []string{"--events", "--json"}, &out); err != nil {
		t.Fatal(err)
	}
	var report audit.Report
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || len(report.Sessions) != 1 {
		t.Fatal(err, out.String())
	}
	events := report.Sessions[0].Events
	id := events[len(events)-1].Request
	out.Reset()
	if err := statusAt(home, []string{"--request", id}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{id, "aws.ecs.describe-services v1", "services api", "services.serviceName api", "outcome ok", "all retained activity"} {
		if !strings.Contains(out.String(), want) {
			t.Fatal(want, out.String())
		}
	}
	if strings.Contains(out.String(), events[0].Request) {
		t.Fatal("included unrelated read")
	}
	if err := statusAt(home, []string{"--request", "bad"}, io.Discard); err == nil {
		t.Fatal("invalid id")
	}
}

func TestRejectMalformedRulesReply(t *testing.T) {
	for _, corrupt := range []func(*policy.Snapshot){
		func(s *policy.Snapshot) { s.Scope.Account = "0000" },
		func(s *policy.Snapshot) { s.Scope.Source = "checkout" },
		func(s *policy.Snapshot) { s.Rules[0].Action += "\nallow everything" },
		func(s *policy.Snapshot) { s.Rules[0].Fields[0] += "\x1b[0m" },
		func(s *policy.Snapshot) { s.Excluded = []string{s.Rules[0].ID} },
		func(s *policy.Snapshot) { s.Rules[0].Revision = 0 },
	} {
		s := testfixture.Scope.Rules("session")
		corrupt(&s)
		if proxy.ValidRules(s) {
			t.Fatal("unsafe or malformed rules accepted")
		}
	}
}

func TestIAMFollowsEffectivePresetAndExclusions(t *testing.T) {
	var out bytes.Buffer
	if err := policyTemplate(strings.Fields("--region eu-central-1 --deny aws.ecs.describe-services"), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "ecs:ListClusters") || strings.Contains(out.String(), "DescribeServices") || strings.Contains(out.String(), "iam:") || strings.Contains(out.String(), "GlobalInventory") {
		t.Fatal(out.String())
	}
	out.Reset()
	if err := policyTemplate(strings.Fields("--region eu-central-1 --preset aws-metadata"), &out); err != nil || !strings.Contains(out.String(), "iam:ListRoles") {
		t.Fatal(err, out.String())
	}
}

func TestRulesProject(t *testing.T) {
	t.Setenv("PERMIT_SESSION", "")
	t.Setenv("PATH", t.TempDir())
	root := t.TempDir()
	t.Chdir(root)
	const data = `{"version":1,"preset":"ecs-diagnostics","cluster":"staging","deny":["aws.ecs.list-services"]}`
	if err := os.WriteFile(settings.ProjectFile, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := Rules([]string{"--project", "--json"}, &out); err != nil {
		t.Fatal(err)
	}
	var snap policy.Snapshot
	if err := json.Unmarshal(out.Bytes(), &snap); err != nil || !snap.Valid() || snap.Scope.Source != "hypothetical" || snap.Scope.Cluster != "staging" {
		t.Fatal(err, snap.Scope)
	}
	if _, ok := snap.Lookup("aws.ecs.service-status"); ok {
		t.Fatal("disabled dependency ignored")
	}
	for _, bad := range []string{"--preset aws-metadata", "--cluster other", "--deny aws.ecs.list-tasks", "--grant x git", "changes"} {
		if err := Rules(strings.Fields("--project "+bad), io.Discard); policy.Code(err) != "usage" {
			t.Fatal(bad, err)
		}
	}
	home := t.TempDir()
	s := testfixture.Scope
	s.Cluster = "*"
	s.Preset = aws.Metadata
	s.Deny = ""
	if err := os.WriteFile(settings.ProjectFile, []byte(`{"version":1,"preset":"aws-metadata","cluster":"*"}`), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := settings.SaveProject(home, root, s, true); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings.ProjectFile, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := hostRules(home, root, "", "", false, false, &out); err != nil || !strings.Contains(out.String(), "Disabled · aws.ecs.list-services") || strings.Contains(out.String(), "aws.iam.list-roles") {
		t.Fatal(err, out.String())
	}
	out.Reset()
	if err := explainCheckout(home, root, []string{"aws", "ecs", "list-services", "--cluster", "staging"}, &out, false); policy.Code(err) != "scope" {
		t.Fatal(err, out.String())
	}
	out.Reset()
	if err := projectDiff(home, root, &out, true); err != nil || !strings.Contains(out.String(), `"requiresApproval":false`) || !strings.Contains(out.String(), `"changed":true`) {
		t.Fatal(err, out.String())
	}
	narrow, err := settings.LaunchScope(home, root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := settings.SaveProject(home, root, narrow, false); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings.ProjectFile, []byte(strings.Replace(data, "staging", "prod", 1)), 0644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := projectDiff(home, root, &out, false); err != nil || !strings.Contains(out.String(), "approval required") || !strings.Contains(out.String(), "+ Scope · checkout") {
		t.Fatal(err, out.String())
	}
	t.Setenv("PERMIT_SESSION", t.TempDir())
	if err := Rules([]string{"--project"}, io.Discard); policy.Code(err) != "policy" {
		t.Fatal(err)
	}
}
