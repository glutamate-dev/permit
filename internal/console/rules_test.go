package console

import (
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestConsoleRuleReviewFollowsSelection(t *testing.T) {
	home := t.TempDir()
	s := testfixture.Scope
	s.Deny = "aws.iam.list-roles"
	testfixture.SaveScope(t, home, s)
	check := func(c *Console, want aws.Scope, source string) {
		t.Helper()
		back, selected := c.page, c.pos
		press(c, "r")
		view := strings.Join(c.lines, "\n")
		if c.page != permissions || c.work != nil || c.journal != nil ||
			!strings.Contains(view, want.Rules(source).Digest()) || !strings.Contains(view, "Scope · "+source) ||
			!strings.Contains(view, "Disabled · "+s.Deny) || !strings.Contains(view, "aws.ecs.list-services v1") ||
			strings.Contains(view, "aws.iam.list-roles v1") || strings.Contains(view, "role pinned") != (want.RoleID != "") {
			t.Fatalf("wrong rules for %s", back)
		}
		press(c, "Gl\x1b")
		if c.page != back || c.pos != selected || c.lines != nil || c.offset != 0 || c.scroll != 0 {
			t.Fatal("did not return to selected scope", c.page)
		}
	}
	check(New(home, t.TempDir(), aws.Scope{}, true), s, "checkout")
	c := New(home, t.TempDir(), s, false)
	check(c, s, "checkout")
	press(c, "s\x12")
	draft := s
	draft.Preset = aws.AllReads
	if got := c.proposed(); got != draft {
		t.Fatal(got)
	}
	press(c, "\x12")
	draft.Preset = aws.Diagnostics
	if got := c.proposed(); got != draft {
		t.Fatal(got)
	}
	press(c, "\r\r\r\r")
	if c.page != review {
		t.Fatal(c.page)
	}
	check(c, draft, "hypothetical")
	press(c, "y")
	draft.RoleID = "AROA12345678901234567"
	c.finish(completion{role: aws.Role{ID: draft.RoleID, Name: "Audit"}})
	check(c, draft, "hypothetical")
	press(c, "\x1b\r")
	draft.RoleID = ""
	check(c, draft, "hypothetical")
}

func TestConsoleShowsChangedRulesBeforeSaving(t *testing.T) {
	s := testfixture.Scope
	c := New(t.TempDir(), t.TempDir(), s, true)
	old, next := s.Rules("checkout"), s.Rules("checkout")
	old.Rules[0].Revision++
	c.ShowDiff(settings.Review{Accepted: old, Current: next})
	view := strings.Join(c.lines, "\n")
	if c.page != permissions || !strings.Contains(view, "Rules changed") ||
		!strings.Contains(view, "- "+old.Rules[0].ID+" v2") || !strings.Contains(view, "+ "+next.Rules[0].ID+" v1") {
		t.Fatal(view)
	}
	press(c, "y\x1b")
	if c.page != setupPage || c.work != nil || c.journal != nil {
		t.Fatal(c.page, c.notice)
	}
	if _, err := settings.Checkout(c.home, c.cwd, nil); err != settings.ErrNoSettings {
		t.Fatal("diff accepted a rule change", err)
	}
}

func TestAllScopeDecisionsRequireVisibleIdentifiers(t *testing.T) {
	s := testfixture.Scope
	s.Profile = strings.Repeat("x", 62)
	c := New(t.TempDir(), t.TempDir(), s, true)
	c.saved = []aws.Scope{s}
	for _, page := range []string{reuse, review, confirm} {
		c.page = page
		narrow := render(t, c, 52, 16)
		if c.reviewWidth() <= 52 || !strings.Contains(narrow, "Resize") || strings.Contains(narrow, "y verify") || strings.Contains(narrow, "y save") {
			t.Fatal(narrow)
		}
		full := render(t, c, c.reviewWidth(), 16)
		if !strings.Contains(full, s.Profile) || strings.Contains(full, "Resize") {
			t.Fatal(full)
		}
	}
}
