package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func saveFixture(t *testing.T, home string, s scope) string {
	t.Helper()
	cwd := t.TempDir()
	if _, err := settings(home, cwd, &s); err != nil {
		t.Fatal(err)
	}
	return cwd
}

func TestSavedScopes(t *testing.T) {
	home := t.TempDir()
	a := testScope
	a.Cluster = ""
	b := a
	b.Cluster = "*"
	c := b
	c.RoleID = "AROA12345678901234567"
	for _, s := range []scope{c, b, a, c, b} {
		saveFixture(t, home, s)
	}
	dir := settingsDir(home)
	source := filepath.Join(home, "other")
	raw := []byte(`{"Profile":"other","Account":"123456789012","Region":"us-east-1"}`)
	for _, path := range []string{source, filepath.Join(dir, "other.json"), filepath.Join(dir, strings.Repeat("a", 64)+".json")} {
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(dir, strings.Repeat("a", 64)+".json"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(source, filepath.Join(dir, strings.Repeat("b", 64)+".json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, strings.Repeat("c", 64)+".json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := savedScopes(home); !slices.Equal(got, []scope{a, b, c}) {
		t.Fatal(got)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if len(savedScopes(home)) != 0 {
		t.Fatal("read public directory")
	}
}

func TestReuseConfirmation(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	s := testScope
	s.Cluster = ""
	old := saveFixture(t, home, s)
	pin := verifiedRole{"AROA12345678901234567", "Audit"}
	pinned := s
	pinned.RoleID = pin.id
	saveFixture(t, home, pinned)
	c := newConsole(home, cwd, scope{}, false, true)
	c.startAfter = "codex"
	press(c, "j\r")
	screen := render(t, c, 52, 16)
	for _, want := range []string{"listing only", pin.id, "save & run codex", "account-wide"} {
		if !strings.Contains(screen, want) {
			t.Fatal(screen)
		}
	}
	if c.page != reuse || c.work != nil || c.pos != 1 {
		t.Fatal(c)
	}
	press(c, "y")
	c.finish(completion{err: errors.New("mismatch")})
	if _, err := launchScope(home, cwd); !errors.Is(err, errNoSettings) || c.quit {
		t.Fatal(err, c)
	}
	press(c, "ky")
	c.finish(completion{role: pin})
	if c.page != confirm || c.proposed() != s {
		t.Fatal(c)
	}
	press(c, "\x1b\x1b")
	if _, err := settings(home, cwd, nil); !errors.Is(err, errNoSettings) || !c.quit || c.scope.Profile != "" {
		t.Fatal(err, c)
	}
	c = newConsole(home, cwd, scope{}, false, true)
	press(c, "y")
	c.finish(completion{role: pin})
	press(c, "y")
	if got, err := launchScope(home, cwd); err != nil || got != pinned || !c.quit {
		t.Fatal(got, err)
	}
	if got, err := settings(home, old, nil); err != nil || got != s {
		t.Fatal(got, err)
	}
	if edit := newConsole(home, cwd, pinned, false, true); edit.page != setupPage || len(edit.saved) != 0 {
		t.Fatal(edit)
	}
}

func TestReuseNewAndConcurrentSetup(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	s := testScope
	s.RoleID = "AROA12345678901234567"
	saveFixture(t, home, s)
	c := newConsole(home, cwd, scope{}, false, false)
	press(c, "sn")
	if c.page != setupPage || c.draft[0] != "" || c.work != nil {
		t.Fatal(c)
	}
	press(c, "\x1bsy")
	if c.page != reuse || c.work == nil {
		t.Fatal(c)
	}
	if _, err := settings(home, cwd, &testScope); err != nil {
		t.Fatal(err)
	}
	c.finish(completion{role: verifiedRole{s.RoleID, "Audit"}})
	if got, err := settings(home, cwd, nil); err != nil || got != testScope || c.page != reuse || c.scope.Profile != "" || c.notice == "" {
		t.Fatal(got, err, c)
	}
}

func TestReviewDirectory(t *testing.T) {
	for _, path := range []string{"/work/api", "/work/" + strings.Repeat("x", 75) + "/api"} {
		c := newConsole(t.TempDir(), path, scope{}, false, false)
		c.saved = []scope{testScope}
		for _, page := range []string{reuse, review, confirm} {
			c.page = page
			screen := render(t, c, 80, 24)
			if !strings.Contains(screen, "/api") || strings.Contains(screen, "SETUP · REA") {
				t.Fatal(screen)
			}
		}
	}
}
