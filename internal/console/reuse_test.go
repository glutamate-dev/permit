package console

import (
	"errors"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestReuseConfirmation(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	s := testfixture.Scope
	s.Cluster = ""
	old := testfixture.SaveScope(t, home, s)
	pin := aws.Role{ID: "AROA12345678901234567", Name: "Audit"}
	pinned := s
	pinned.RoleID = pin.ID
	testfixture.SaveScope(t, home, pinned)
	c := New(home, cwd, aws.Scope{}, true)
	c.StartAfter = "codex"
	press(c, "j\r")
	screen := render(t, c, 52, 16)
	for _, want := range []string{"listing only", pin.ID, "save & run codex", "account-wide"} {
		if !strings.Contains(screen, want) {
			t.Fatal(screen)
		}
	}
	if c.page != reuse || c.work != nil || c.pos != 1 {
		t.Fatal(c)
	}
	press(c, "y")
	c.finish(completion{err: errors.New("mismatch")})
	if _, err := settings.LaunchScope(home, cwd); !errors.Is(err, settings.ErrNoSettings) || c.quit {
		t.Fatal(err, c)
	}
	press(c, "ky")
	c.finish(completion{role: pin})
	if c.page != confirm || c.proposed() != s {
		t.Fatal(c)
	}
	press(c, "\x1b\x1b")
	if _, err := settings.Checkout(home, cwd, nil); !errors.Is(err, settings.ErrNoSettings) || !c.quit || c.Scope.Profile != "" {
		t.Fatal(err, c)
	}
	c = New(home, cwd, aws.Scope{}, true)
	press(c, "y")
	c.finish(completion{role: pin})
	press(c, "y")
	if got, err := settings.LaunchScope(home, cwd); err != nil || got != pinned || !c.quit {
		t.Fatal(got, err)
	}
	if got, err := settings.Checkout(home, old, nil); err != nil || got != s {
		t.Fatal(got, err)
	}
	if edit := New(home, cwd, pinned, true); edit.page != setupPage || len(edit.saved) != 0 {
		t.Fatal(edit)
	}
}

func TestReuseNewAndConcurrentSetup(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	s := testfixture.Scope
	s.RoleID = "AROA12345678901234567"
	testfixture.SaveScope(t, home, s)
	c := New(home, cwd, aws.Scope{}, false)
	press(c, "n")
	if c.page != setupPage || c.draft[0] != "" || c.work != nil {
		t.Fatal(c)
	}
	press(c, "\x1by")
	if c.page != reuse || c.work == nil {
		t.Fatal(c)
	}
	if _, err := settings.Checkout(home, cwd, &testfixture.Scope); err != nil {
		t.Fatal(err)
	}
	c.finish(completion{role: aws.Role{ID: s.RoleID, Name: "Audit"}})
	if got, err := settings.Checkout(home, cwd, nil); err != nil || got != testfixture.Scope || c.page != reuse || c.Scope.Profile != "" || c.notice == "" {
		t.Fatal(got, err, c)
	}
}

func TestReviewDirectory(t *testing.T) {
	for _, path := range []string{"/work/api", "/work/" + strings.Repeat("x", 75) + "/api"} {
		c := New(t.TempDir(), path, aws.Scope{}, false)
		c.saved = []aws.Scope{testfixture.Scope}
		for _, page := range []string{reuse, review, confirm} {
			c.page = page
			screen := render(t, c, 80, 24)
			if !strings.Contains(screen, "/api") || strings.Contains(screen, "SETUP · REA") {
				t.Fatal(screen)
			}
		}
	}
}
