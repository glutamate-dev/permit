package settings_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func allowed(g access.Grants, request string) bool {
	return g.Preview(strings.Fields(request), "session").Decision.ErrorValue() == nil
}

func accessFixture(t *testing.T) (home, cwd string) {
	t.Helper()
	home = testfixture.PhysicalDir(t)
	s := testfixture.Scope
	s.Preset, s.RoleID = aws.Diagnostics, "AROA12345678901234567"
	cwd = testfixture.SaveScope(t, home, s)
	return home, cwd
}

func on(t *testing.T, home, cwd string, ids ...string) {
	t.Helper()
	if err := settings.SwitchOn(home, cwd, ids, settings.Choice{}); err != nil {
		t.Fatal(ids, err)
	}
}

func TestAccessDefaultsToAWSReads(t *testing.T) {
	home, cwd := accessFixture(t)
	g := settings.LoadAccess(home, cwd)
	if !allowed(g, "aws ecs list-clusters") || allowed(g, "kubectl get pods") || g.AWS == nil || g.ChangeECS != "" {
		t.Fatal(g)
	}
	if g := settings.LoadAccess(home, t.TempDir()); g.AWS != nil || !strings.Contains(g.Unavailable["aws"], "permit setup") {
		t.Fatal(g)
	}
	if _, found, err := settings.ReadAccess(home, t.TempDir()); found || err != nil {
		t.Fatal(found, err)
	}
}

func TestSwitchesFollowDependenciesAndGrants(t *testing.T) {
	home, cwd := accessFixture(t)
	var choice *settings.GrantChoice
	if err := settings.SwitchOn(home, cwd, []string{"kube"}, settings.Choice{}); !errors.As(err, &choice) || len(choice.Names) != 0 {
		t.Fatal(err)
	}
	k := testfixture.Kube(home)
	k.Logs = true
	if err := settings.SaveKube(home, k); err != nil {
		t.Fatal(err)
	}
	on(t, home, cwd, "changes.kube")
	g := settings.LoadAccess(home, cwd)
	if !g.ChangeKube || !allowed(g, "kubectl get pods") || allowed(g, "kubectl logs api") {
		t.Fatal("logs need their own switch", g)
	}
	on(t, home, cwd, "kube.logs", "changes.ecs")
	g = settings.LoadAccess(home, cwd)
	if !allowed(g, "kubectl logs api") || g.ChangeECS != "demo" || !g.Rules("session").Valid() {
		t.Fatal(g)
	}
	if err := settings.SwitchOff(home, cwd, []string{"kube", "aws.ecs.list-tasks"}); err != nil {
		t.Fatal(err)
	}
	a, _, err := settings.ReadAccess(home, cwd)
	g = settings.LoadAccess(home, cwd)
	if err != nil || !slices.Equal(a.On, []string{"aws", "changes.ecs"}) || g.ChangeKube || allowed(g, "kubectl get pods") || allowed(g, "aws ecs list-tasks --cluster demo") {
		t.Fatal(a, err)
	}
	// A required inspection read takes proposals with it, not AWS reads.
	if err := settings.SwitchOff(home, cwd, []string{"aws.ecs.describe-services"}); err != nil {
		t.Fatal(err)
	}
	if g = settings.LoadAccess(home, cwd); g.ChangeECS != "" || !allowed(g, "aws ecs list-clusters") || g.Unavailable["changes"] == "" {
		t.Fatal(g)
	}
	if err := settings.SwitchOn(home, cwd, []string{"nonsense"}, settings.Choice{}); policy.Code(err) != "usage" {
		t.Fatal(err)
	}
	// A second grant requires a choice.
	other := k
	other.Name = "other"
	if err := settings.SaveKube(home, other); err != nil {
		t.Fatal(err)
	}
	fresh := testfixture.SaveScope(t, home, testfixture.Scope)
	if err := settings.SwitchOn(home, fresh, []string{"kube"}, settings.Choice{}); !errors.As(err, &choice) || len(choice.Names) != 2 {
		t.Fatal(err)
	}
	if err := settings.SwitchOn(home, fresh, []string{"kube"}, settings.Choice{Grant: "other"}); err != nil || settings.LoadAccess(home, fresh).Kubernetes.Name != "other" {
		t.Fatal(err)
	}
}

func TestReplacedGrantNeedsSwitchingOnAgain(t *testing.T) {
	home, cwd := accessFixture(t)
	k := testfixture.Kube(home)
	if err := settings.SaveKube(home, k); err != nil {
		t.Fatal(err)
	}
	on(t, home, cwd, "kube")
	path, _ := settings.GrantFile(home, "kubectl", k.Name)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	k.Created = k.Created.Add(time.Second)
	if err := settings.SaveKube(home, k); err != nil {
		t.Fatal(err)
	}
	g := settings.LoadAccess(home, cwd)
	if g.Kubernetes != nil || g.Unavailable["kubectl"] == "" || !allowed(g, "aws ecs list-clusters") {
		t.Fatal("a stale grant must disable only itself", g)
	}
	on(t, home, cwd, "kube")
	if g = settings.LoadAccess(home, cwd); g.Kubernetes == nil {
		t.Fatal(g)
	}
}

func TestWiderAWSRuleExposesNothingElse(t *testing.T) {
	home, cwd := accessFixture(t)
	before := settings.LoadAccess(home, cwd).Rules("session")
	on(t, home, cwd, "aws.iam.list-roles")
	after := settings.LoadAccess(home, cwd).Rules("session")
	if diff := policy.Diff(before, after); len(diff) != 1 || diff[0].ID != "aws.iam.list-roles" || diff[0].Kind != "added" {
		t.Fatal(diff)
	}
	if err := settings.SwitchOff(home, cwd, []string{"aws.iam.list-roles"}); err != nil {
		t.Fatal(err)
	}
	if got := settings.LoadAccess(home, cwd).Rules("session"); len(got.Rules) != len(before.Rules) {
		t.Fatal(len(got.Rules))
	}
}

func TestSwitchesStayWithinProjectFile(t *testing.T) {
	home, cwd := testfixture.PhysicalDir(t), testfixture.PhysicalDir(t)
	file := `{"version":1,"preset":"ecs-diagnostics","cluster":"demo","deny":["aws.ecs.list-tasks"]}`
	if err := os.WriteFile(filepath.Join(cwd, settings.ProjectFile), []byte(file), 0600); err != nil {
		t.Fatal(err)
	}
	s := testfixture.Scope
	s.Preset, s.Deny = aws.Diagnostics, "aws.ecs.list-tasks"
	if _, err := settings.SaveProject(home, cwd, s, true); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"aws.ecs.list-tasks", "aws.iam.list-roles"} {
		if err := settings.SwitchOn(home, cwd, []string{id}, settings.Choice{}); err == nil || !strings.Contains(err.Error(), ".permit.json") {
			t.Fatal(id, err)
		}
	}
	if err := settings.SwitchOff(home, cwd, []string{"aws.ecs.list-clusters"}); err != nil {
		t.Fatal(err)
	}
	if g := settings.LoadAccess(home, cwd); g.AWS == nil || allowed(g, "aws ecs list-clusters") || !allowed(g, "aws ecs list-services --cluster demo") {
		t.Fatal(g)
	}
}

func TestUnreadableSwitchesDenyEverything(t *testing.T) {
	home, cwd := accessFixture(t)
	on(t, home, cwd, "aws")
	files, _ := filepath.Glob(filepath.Join(settings.Dir(home), "access-*.json"))
	if len(files) != 1 {
		t.Fatal(files)
	}
	for _, raw := range []string{"", `{"Schema":2}`, `{"Schema":1,"On":["root"]}`, `{"Schema":1,"On":["kube.logs"]}`} {
		if err := os.WriteFile(files[0], []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if g := settings.LoadAccess(home, cwd); allowed(g, "aws ecs list-clusters") || len(g.Rules("session").Rules) != 0 {
			t.Fatal(raw)
		}
		if err := settings.SwitchOn(home, cwd, []string{"aws"}, settings.Choice{}); err == nil {
			t.Fatal("replaced unreadable switches")
		}
	}
	if err := settings.ResetAccess(home, cwd); err != nil || !allowed(settings.LoadAccess(home, cwd), "aws ecs list-clusters") {
		t.Fatal(err)
	}
}

// A nested directory uses its nearest switches with the scope beside them.
func TestAccessAndScopeShareADirectory(t *testing.T) {
	home, cwd := accessFixture(t)
	sub := filepath.Join(cwd, "sub")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	if err := settings.SwitchOff(home, sub, []string{"aws"}); err != nil {
		t.Fatal(err)
	}
	if g := settings.LoadAccess(home, cwd); g.AWS != nil {
		t.Fatal("switches were not saved beside the scope")
	}
}
