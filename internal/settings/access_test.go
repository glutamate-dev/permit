package settings_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func allowed(g access.Grants, request string) bool {
	return g.Compile(strings.Fields(request), "session").Decision.ErrorValue() == nil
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
	if err := settings.SwitchOn(home, cwd, ids, ""); err != nil {
		t.Fatal(ids, err)
	}
}

func TestAccessDefaultsToAWSReads(t *testing.T) {
	home, cwd := accessFixture(t)
	g := settings.LoadAccess(home, cwd)
	if !allowed(g, "aws ecs list-clusters") || allowed(g, "changes scope") || g.AWS == nil || g.ChangeECS != "" {
		t.Fatal(g)
	}
	if g := settings.LoadAccess(home, t.TempDir()); g.AWS != nil || !strings.Contains(g.Unavailable["aws"], "permit setup") {
		t.Fatal(g)
	}
	if _, found, err := settings.ReadAccess(home, t.TempDir()); found || err != nil {
		t.Fatal(found, err)
	}
}

func TestSwitchesFollowDependencies(t *testing.T) {
	home, cwd := accessFixture(t)
	if err := settings.SwitchOff(home, cwd, []string{"aws"}); err != nil {
		t.Fatal(err)
	}
	on(t, home, cwd, "changes.ecs")
	g := settings.LoadAccess(home, cwd)
	if g.ChangeECS != "demo" || !allowed(g, "changes scope") || !allowed(g, "aws ecs list-clusters") || !g.Rules("session").Valid() {
		t.Fatal("proposals did not switch on the reads they need", g)
	}
	if err := settings.SwitchOff(home, cwd, []string{"aws.ecs.list-tasks"}); err != nil {
		t.Fatal(err)
	}
	if g = settings.LoadAccess(home, cwd); g.ChangeECS != "demo" || allowed(g, "aws ecs list-tasks --cluster demo") {
		t.Fatal(g)
	}
	// A required inspection read takes proposals with it, not AWS reads.
	if err := settings.SwitchOff(home, cwd, []string{"aws.ecs.describe-services"}); err != nil {
		t.Fatal(err)
	}
	if g = settings.LoadAccess(home, cwd); g.ChangeECS != "" || !allowed(g, "aws ecs list-clusters") || g.Unavailable["changes"] == "" {
		t.Fatal(g)
	}
	if err := settings.SwitchOff(home, cwd, []string{"aws"}); err != nil {
		t.Fatal(err)
	}
	if a, _, err := settings.ReadAccess(home, cwd); err != nil || len(a.On) != 0 {
		t.Fatal("dependents stayed on", a, err)
	}
	for _, id := range []string{"nonsense", "kube", "git.push"} {
		if err := settings.SwitchOn(home, cwd, []string{id}, ""); policy.Code(err) != "usage" {
			t.Fatal(id, err)
		}
	}
	if err := settings.SwitchOn(home, testfixture.PhysicalDir(t), []string{"aws"}, ""); !errors.Is(err, settings.ErrNoSettings) {
		t.Fatal(err)
	}
}

// Reads may cover every cluster. Proposals always name one.
func TestProposalsNeedOneCluster(t *testing.T) {
	home := testfixture.PhysicalDir(t)
	s := testfixture.Scope
	s.Cluster, s.RoleID = "*", "AROA12345678901234567"
	cwd := testfixture.SaveScope(t, home, s)
	if err := settings.SwitchOn(home, cwd, []string{"changes.ecs"}, ""); !errors.Is(err, settings.ErrNoCluster) {
		t.Fatal(err)
	}
	if a, _, err := settings.ReadAccess(home, cwd); err != nil || a.Enabled("changes.ecs") {
		t.Fatal("saved an incomplete switch", a, err)
	}
	for _, cluster := range []string{"*", "a b", "--region"} {
		if err := settings.SwitchOn(home, cwd, []string{"changes.ecs"}, cluster); err == nil {
			t.Fatal("accepted", cluster)
		}
	}
	if err := settings.SwitchOn(home, cwd, []string{"changes.ecs"}, "staging"); err != nil {
		t.Fatal(err)
	}
	if g := settings.LoadAccess(home, cwd); g.ChangeECS != "staging" || !allowed(g, "aws ecs list-services --cluster other") {
		t.Fatal(g)
	}
	s.RoleID = ""
	unpinned := testfixture.SaveScope(t, home, s)
	if err := settings.SwitchOn(home, unpinned, []string{"changes.ecs"}, "staging"); err == nil {
		t.Fatal("proposals without a pinned role")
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
		if err := settings.SwitchOn(home, cwd, []string{id}, ""); err == nil || !strings.Contains(err.Error(), ".permit.json") {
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
	for _, raw := range []string{"", `{"Schema":2}`, `{"Schema":1,"On":["root"]}`, `{"Schema":1,"On":["changes.ecs"]}`} {
		if err := os.WriteFile(files[0], []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if g := settings.LoadAccess(home, cwd); allowed(g, "aws ecs list-clusters") || len(g.Rules("session").Rules) != 0 {
			t.Fatal(raw)
		}
		if err := settings.SwitchOn(home, cwd, []string{"aws"}, ""); err == nil {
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
