package console

import (
	"errors"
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
	if err := settings.SaveKube(home, testfixture.Kube(home)); err != nil {
		t.Fatal(err)
	}
	c := New(home, cwd, s, false)
	press(c, "p")
	if text := render(t, c, 80, 24); c.page != accessPage || !strings.Contains(text, "[x] AWS reads") || !strings.Contains(text, "[ ] Kubernetes reads") {
		t.Fatal(text)
	}
	press(c, "j ")
	if !slices.Equal(enabled(t, c), []string{"aws", "kube"}) {
		t.Fatal(enabled(t, c), c.notice)
	}
	// Logs state the consequence first. Esc changes nothing.
	press(c, "j ")
	if text := render(t, c, 52, 16); c.page != consentPage || !strings.Contains(text, "secrets") || !strings.Contains(text, "y switch on") {
		t.Fatal(text)
	}
	press(c, "\x1b")
	if c.page != accessPage || slices.Contains(enabled(t, c), "kube.logs") {
		t.Fatal(c.page)
	}
	press(c, " y")
	if !slices.Contains(enabled(t, c), "kube.logs") {
		t.Fatal(c.notice)
	}
	// Individual rules.
	press(c, "g\r")
	if c.page != pickPage && c.page != accessRules && c.page != accessPage {
		t.Fatal(c.page)
	}
	press(c, "\x1b")
	c.openAccess()
	c.access.row = 1
	press(c, "\r")
	if c.page != accessRules || !strings.Contains(render(t, c, 80, 24), "[x] kube.describe") {
		t.Fatal(c.page)
	}
	press(c, " ")
	if a, _, _ := settings.ReadAccess(home, cwd); !slices.Equal(a.Off, []string{"kube.describe"}) {
		t.Fatal(a)
	}
	press(c, "\x1b ")
	if slices.Contains(enabled(t, c), "kube.logs") {
		t.Fatal("dependents stayed on")
	}
	press(c, "l")
	if c.page != launch || !strings.Contains(render(t, c, 80, 24), "Permissions") {
		t.Fatal(c.page)
	}
}

func TestPermissionsWithoutAWS(t *testing.T) {
	home, cwd := testfixture.PhysicalDir(t), testfixture.PhysicalDir(t)
	c, err := FirstAccess(home, cwd, "codex")
	if err != nil || c.page != accessPage || !strings.Contains(render(t, c, 80, 24), "start codex") {
		t.Fatal(err, c.page)
	}
	// No grant yet, so the form opens. Its result is switched on.
	press(c, "j shop\r")
	if c.page != formPage || c.access.fields[0].value != "shop" || !strings.Contains(render(t, c, 80, 24), "Context") {
		t.Fatal(c.page, c.access.fields)
	}
	press(c, "\r")
	if c.work == nil || c.access.choice.Grant != "shop" {
		t.Fatal("form did not submit", c.notice)
	}
	c.finish(completion{err: errors.New("Nothing saved · check the values")})
	if c.page != formPage || c.notice == "" {
		t.Fatal(c.page)
	}
	g := testfixture.Kube(home)
	g.Name = "shop"
	if err := settings.SaveKube(home, g); err != nil {
		t.Fatal(err)
	}
	c.finish(completion{})
	if c.page != accessPage || !slices.Equal(enabled(t, c), []string{"kube"}) {
		t.Fatal(c.page, c.notice, enabled(t, c))
	}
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

func TestGrantForms(t *testing.T) {
	for kind, tc := range map[string]struct {
		values []string
		base   string
		args   string
	}{
		"kubectl":  {[]string{"shop", ""}, "shop", "--namespace shop --logs"},
		"git":      {[]string{"main agent/*", "origin"}, "code", "--branch main --branch agent/* --remote origin"},
		"mysql":    {[]string{"db", "", "app", "analyst", "orders=id,status users=id"}, "app", "--instance db --database app --db-user analyst --table orders=id,status --table users=id"},
		"redshift": {[]string{"wh", "analytics", "", "reports.orders=country"}, "analytics", "--cluster wh --database analytics --view reports.orders=country"},
	} {
		base, args := grantArgs(kind, tc.values)
		if base != tc.base || strings.Join(args, " ") != tc.args {
			t.Fatal(kind, base, args)
		}
	}
}
