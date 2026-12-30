package session

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/store"
)

func TestAgent(t *testing.T) {
	home := t.TempDir()
	for _, m := range markers {
		t.Setenv(m.name, "")
	}
	t.Setenv(Variable, "")
	if got := Agent(home); got != "" {
		t.Error(got)
	}
	t.Setenv(Variable, "codex")
	if got := Agent(home); got != "codex" {
		t.Error(got)
	}
	t.Setenv("CLAUDECODE", "1")
	if got := Agent(home); got != "claude" {
		t.Error(got)
	}
}

func TestReal(t *testing.T) {
	home, other := t.TempDir(), t.TempDir()
	if err := (store.Store{Home: home}).Create(); err != nil {
		t.Fatal(err)
	}
	bin := store.Bin(home)
	os.Mkdir(bin, 0700)
	link := filepath.Join(t.TempDir(), "link")
	os.Symlink(bin, link)
	for _, dir := range []string{bin, other} {
		os.WriteFile(filepath.Join(dir, "aws"), nil, 0700)
	}
	t.Setenv("PATH", strings.Join([]string{"", ".", bin, link, other}, ":"))
	if got := Real(home, "aws"); got != filepath.Join(other, "aws") {
		t.Error(got)
	}
	if got := Real(home, "claude"); got != "" {
		t.Error(got)
	}
}

func TestEnvironment(t *testing.T) {
	env := environment([]string{"PATH=/bin", "AWS_PROFILE=demo", "AWS_REGION=x", "AWS_SECRET_ACCESS_KEY=hunter2", "AWS_SESSION_TOKEN=hunter2", Variable + "=old", "HOME=/x"}, "/h", "claude")
	want := []string{"AWS_PROFILE=demo", "AWS_REGION=x", "HOME=/x", "PATH=/h/.permit/bin:/bin", Variable + "=claude"}
	if !slices.Equal(env, want) {
		t.Error(env)
	}
}

func TestWithNote(t *testing.T) {
	file := filepath.Join(t.TempDir(), "note")
	os.WriteFile(file, []byte("from a file"), 0600)
	for _, c := range []struct{ in, want []string }{
		{nil, []string{"--append-system-prompt", "NOTE"}},
		{[]string{"-p", "hi"}, []string{"--append-system-prompt", "NOTE", "-p", "hi"}},
		{[]string{"--append-system-prompt", "mine", "-c"}, []string{"--append-system-prompt", "NOTE\n\nmine", "-c"}},
		{[]string{"--append-system-prompt=mine"}, []string{"--append-system-prompt", "NOTE\n\nmine"}},
		{[]string{"--append-system-prompt-file", file}, []string{"--append-system-prompt", "NOTE\n\nfrom a file"}},
		{[]string{"--", "--append-system-prompt"}, []string{"--append-system-prompt", "NOTE", "--", "--append-system-prompt"}},
	} {
		if got, err := withNote(c.in, "NOTE"); err != nil || !slices.Equal(got, c.want) {
			t.Error(c.in, got, err)
		}
	}
	if _, err := withNote([]string{"--append-system-prompt"}, "NOTE"); err == nil {
		t.Error("no value")
	}
}

func TestResolve(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := func(name string) string { return filepath.Join(dir, name) }
	os.Mkdir(at("real"), 0700)
	os.Symlink("real", at("link"))
	os.Symlink(at("later"), at("dangling"))
	for path, want := range map[string][]string{
		"real": {at("real")}, "link": {at("link"), at("real")}, "missing/x": {at("missing/x")},
		"link/new/x": {at("link/new/x"), at("real/new/x")}, "dangling": {at("dangling"), at("later")},
	} {
		if got, err := resolve(at(path)); err != nil || !slices.Equal(got, want) {
			t.Error(path, got, err)
		}
	}
	os.Symlink(at("loop"), at("loop"))
	if got, err := resolve(at("loop")); err == nil {
		t.Error(got)
	}
}
