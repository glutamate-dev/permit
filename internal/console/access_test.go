package console

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func enabled(t *testing.T, c *Console) []string {
	t.Helper()
	a, _, err := settings.ReadAccess(c.home, c.cwd)
	if err != nil {
		t.Fatal(err)
	}
	return a.On
}

func TestPermissionsPage(t *testing.T) {
	home := testfixture.PhysicalDir(t)
	s := testfixture.Scope
	s.RoleID = "AROA12345678901234567"
	cwd := testfixture.SaveScope(t, home, s)
	c := New(home, cwd, s, false)
	press(c, "p")
	if text := render(t, c, 80, 24); c.page != accessPage || !strings.Contains(text, "[x] AWS reads") || !strings.Contains(text, "[ ]   Propose ECS changes") {
		t.Fatal(text)
	}
	// Proposals state the consequence first. Esc changes nothing.
	press(c, "j ")
	if text := render(t, c, 52, 16); c.page != consentPage || !strings.Contains(text, "approval") || !strings.Contains(text, "y switch on") {
		t.Fatal(text)
	}
	press(c, "\x1b")
	if c.page != accessPage || slices.Contains(enabled(t, c), "changes.ecs") {
		t.Fatal(c.page)
	}
	press(c, " y")
	if !slices.Equal(enabled(t, c), []string{"aws", "changes.ecs"}) || !strings.Contains(render(t, c, 80, 24), "ECS demo") {
		t.Fatal(enabled(t, c), c.notice)
	}
	// Individual rules.
	press(c, "k\r")
	first := c.access.rows[0].Rules[0].ID
	if c.page != accessRules || !strings.Contains(render(t, c, 80, 24), "[x] "+first) {
		t.Fatal(c.page)
	}
	press(c, " ")
	if a, _, _ := settings.ReadAccess(home, cwd); !slices.Equal(a.Off, []string{first}) {
		t.Fatal(a)
	}
	press(c, "\x1b ")
	if len(enabled(t, c)) != 0 {
		t.Fatal("dependents stayed on", enabled(t, c))
	}
	press(c, "l")
	if c.page != launch || !strings.Contains(render(t, c, 80, 24), "Permissions") {
		t.Fatal(c.page)
	}
}

func TestPermissionsAskForOneCluster(t *testing.T) {
	home := testfixture.PhysicalDir(t)
	s := testfixture.Scope
	s.RoleID, s.Cluster = "AROA12345678901234567", "*"
	c := New(home, testfixture.SaveScope(t, home, s), s, false)
	press(c, "pj y")
	if text := render(t, c, 52, 16); c.page != clusterPage || !strings.Contains(text, "ECS cluster") {
		t.Fatal(c.page, text)
	}
	press(c, "*\r")
	if c.page != clusterPage || c.notice == "" || len(enabled(t, c)) != 1 {
		t.Fatal(c.page, c.notice)
	}
	press(c, "\x1b")
	if c.page != accessPage || len(enabled(t, c)) != 1 {
		t.Fatal(c.page)
	}
	press(c, " ystaging\r")
	if c.page != accessPage || !slices.Contains(enabled(t, c), "changes.ecs") || settings.LoadAccess(home, c.cwd).ChangeECS != "staging" {
		t.Fatal(c.page, c.notice)
	}
}

func TestPermissionsWithoutAWS(t *testing.T) {
	home, cwd := testfixture.PhysicalDir(t), testfixture.PhysicalDir(t)
	c, err := FirstAccess(home, cwd, "codex")
	if err != nil || c.page != accessPage || !strings.Contains(render(t, c, 80, 24), "start codex") {
		t.Fatal(err, c.page)
	}
	// An agent may start without any AWS access.
	press(c, "l")
	if !c.quit || !c.Ready {
		t.Fatal("did not start")
	}
	// Leaving never starts an agent.
	c, _ = FirstAccess(home, testfixture.PhysicalDir(t), "codex")
	press(c, "\x1b")
	if !c.quit || c.Ready {
		t.Fatal("started after cancellation")
	}
}

func TestPermissionsSetsUpAWS(t *testing.T) {
	home, cwd := testfixture.PhysicalDir(t), testfixture.PhysicalDir(t)
	s := testfixture.Scope
	s.RoleID = "AROA12345678901234567"
	testfixture.SaveScope(t, home, s)
	c, err := FirstAccess(home, cwd, "sh")
	if err != nil {
		t.Fatal(err)
	}
	press(c, " ")
	if c.page != reuse || strings.Contains(render(t, c, 80, 24), "run sh") {
		t.Fatal(c.page)
	}
	press(c, "q")
	if c.page != accessPage || c.quit {
		t.Fatal("setup did not return", c.page)
	}
	press(c, " y")
	c.finish(completion{role: aws.Role{ID: s.RoleID}})
	if c.page != accessPage || c.quit || !slices.Equal(enabled(t, c), []string{"aws"}) || c.Scope.Profile == "" {
		t.Fatal(c.page, c.notice)
	}
}

func TestPermissionsUnreadable(t *testing.T) {
	home := testfixture.PhysicalDir(t)
	cwd := testfixture.SaveScope(t, home, testfixture.Scope)
	if err := settings.SwitchOff(home, cwd, []string{"aws"}); err != nil {
		t.Fatal(err)
	}
	files, _ := os.ReadDir(settings.Dir(home))
	for _, f := range files {
		if strings.HasPrefix(f.Name(), "access-") {
			if err := os.WriteFile(settings.Dir(home)+"/"+f.Name(), []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	c := New(home, cwd, testfixture.Scope, false)
	press(c, "p")
	if text := render(t, c, 80, 24); !strings.Contains(text, "unreadable") {
		t.Fatal(text)
	}
	press(c, " \rx")
	if len(c.access.rows) == 0 || !slices.Equal(enabled(t, c), []string{"aws"}) {
		t.Fatal(c.notice)
	}
}
