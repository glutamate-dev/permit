package settings_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestSettingsBoundToCheckout(t *testing.T) {
	home, repo, other := t.TempDir(), t.TempDir(), t.TempDir()
	if _, err := settings.Checkout(home, repo, nil); err == nil {
		t.Fatal("unexpected default")
	}
	if got, err := settings.Checkout(home, repo, &testfixture.Scope); err != nil || got != testfixture.Scope {
		t.Fatal(got, err)
	}
	if got, err := settings.Checkout(home, repo, nil); err != nil || got != testfixture.Scope {
		t.Fatal(got, err)
	}
	if _, err := settings.Checkout(home, other, nil); err == nil {
		t.Fatal("settings leaked to sibling")
	}
	dir := settings.Dir(home)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatal(entries, err)
	}
	file := filepath.Join(dir, entries[0].Name())
	if err = os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = settings.Checkout(home, repo, nil); err == nil {
		t.Fatal("nonprivate file accepted")
	}
	bad := testfixture.Scope
	bad.Profile = "invalid profile"
	if _, err = settings.Checkout(home, repo, &bad); err == nil {
		t.Fatal("invalid save")
	}
}

func TestCheckoutLaunchScope(t *testing.T) {
	home := testfixture.PhysicalDir(t)
	repo := filepath.Join(home, "repo")
	sub := filepath.Join(repo, "src")
	if err := os.MkdirAll(sub, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := settings.Checkout(home, repo, &testfixture.Scope); err != nil {
		t.Fatal(err)
	}
	got, err := settings.LaunchScope(home, sub)
	if err != nil || got != testfixture.Scope {
		t.Fatal(got, err)
	}
	if err := os.WriteFile(filepath.Join(sub, ".git"), []byte("gitdir: ../other"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := settings.LaunchScope(home, sub); !errors.Is(err, settings.ErrNoSettings) {
		t.Fatal(err)
	}
	if _, err := settings.Checkout(home, sub, &testfixture.Scope); err != nil {
		t.Fatal(err)
	}
	got, err = settings.LaunchScope(home, sub)
	if err != nil || got != testfixture.Scope {
		t.Fatal(got, err)
	}
}

func TestSavedScopes(t *testing.T) {
	home := t.TempDir()
	a := testfixture.Scope
	a.Cluster = ""
	b := a
	b.Cluster = "*"
	c := b
	c.RoleID = "AROA12345678901234567"
	for _, s := range []aws.Scope{c, b, a, c, b} {
		testfixture.SaveScope(t, home, s)
	}
	dir := settings.Dir(home)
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
	if got := settings.SavedScopes(home); !slices.Equal(got, []aws.Scope{a, b, c}) {
		t.Fatal(got)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if len(settings.SavedScopes(home)) != 0 {
		t.Fatal("read public directory")
	}
}
