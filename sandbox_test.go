package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Resolve as the launcher does. macOS temporary directories are symlinks.
func physicalDir(t *testing.T, elem ...string) string {
	t.Helper()
	dir := filepath.Join(append([]string{t.TempDir()}, elem...)...)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRefuseBroadWorkspace(t *testing.T) {
	home := physicalDir(t, "user")
	project := filepath.Join(home, "project")
	tools := physicalDir(t, "tools", "bin")
	if err := os.Mkdir(project, 0700); err != nil {
		t.Fatal(err)
	}
	old := hostPrefixes
	defer func() { hostPrefixes = old }()
	hostPrefixes = []string{filepath.Dir(tools), "/missing/prefix"}
	for _, dir := range []string{"/", home, filepath.Dir(home), tools, filepath.Dir(tools), filepath.Dir(filepath.Dir(tools))} {
		if checkWorkspace(home, dir) == nil {
			t.Error("accepted", dir)
		}
	}
	if err := checkWorkspace(home, project); err != nil {
		t.Error(err)
	}
}

func TestSeatbeltPaths(t *testing.T) {
	home, workspace := physicalDir(t), physicalDir(t)
	t.Setenv("TMPDIR", physicalDir(t))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	build := func(agent string) string {
		t.Helper()
		args, err := seatbelt(agent, home, workspace, []string{workspace + "/permit"}, []string{home + "/.aws"})
		if err != nil {
			t.Fatal(err)
		}
		rules := args[len(args)-1]
		if strings.Contains(rules, home) || strings.Contains(rules, workspace) || strings.Count(rules, "(") != strings.Count(rules, ")") {
			t.Fatal(rules)
		}
		if strings.Contains(rules, "(deny network*)") != (agent == "sh") {
			t.Fatal("unexpected network rule", agent)
		}
		return strings.Join(args, "\n") + "\n"
	}
	if state := "=" + home + "/.claude\n"; !strings.Contains(build("claude"), state) || strings.Contains(build("sh"), state) {
		t.Fatal("agent state is for Claude only")
	}
	state := physicalDir(t)
	t.Setenv("CLAUDE_CONFIG_DIR", state)
	if got := build("claude"); !strings.Contains(got, "="+state+"\n") || strings.Contains(got, home+"/.claude") {
		t.Fatal(got)
	}
	// An environment setting must not make the whole home directory writable.
	for _, name := range []string{"CLAUDE_CONFIG_DIR", "TMPDIR"} {
		t.Run(name, func(t *testing.T) {
			for _, dir := range []string{home, filepath.Dir(home), "/"} {
				t.Setenv(name, dir)
				if _, err := seatbelt("claude", home, workspace, nil, nil); err == nil {
					t.Error("accepted", dir)
				}
			}
		})
	}
	var p params
	if got := p.match("subpath", nil); got != "(require-any)" || !slices.Equal(p, nil) {
		t.Fatal(got)
	}
}
