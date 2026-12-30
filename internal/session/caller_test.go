package session

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCaller(t *testing.T) {
	for _, m := range agentMarkers {
		t.Setenv(m.name, "")
	}
	if Caller(true) != Person || Caller(false) != Script {
		t.Fatal(Caller(true), Caller(false))
	}
	for name, want := range map[string]string{"CLAUDECODE": "claude", "CODEX_THREAD_ID": "codex", "CURSOR_AGENT": Agent, "AI_AGENT": Agent} {
		t.Setenv(name, "1")
		// A terminal does not turn an agent into a person.
		if Caller(true) != want || Caller(false) != want {
			t.Error(name, Caller(true))
		}
		t.Setenv(name, "")
	}
}

func TestWrapper(t *testing.T) {
	home := t.TempDir()
	exe, real := filepath.Join(home, "it's permit"), filepath.Join(home, "real")
	if err := os.MkdirAll(real, 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{exe, filepath.Join(real, "aws")} {
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	var out strings.Builder
	for range 2 { // every new shell runs it
		out.Reset()
		if err := InstallWrapper(&out, home, exe); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(WrapperDir(home), "aws")
	if target, err := os.Readlink(link); err != nil || target != exe {
		t.Fatal(target, err)
	}
	for _, shell := range []string{"/bin/zsh", "/bin/bash"} {
		cmd := exec.Command(shell, "-c", out.String()+out.String()+`command -v aws; echo "$PATH"`)
		cmd.Env = []string{"PATH=" + real + ":/usr/bin:/bin"}
		raw, err := cmd.CombinedOutput()
		if lines := strings.Split(string(raw), "\n"); err != nil || lines[0] != link || strings.Count(string(raw), WrapperDir(home)) != 2 {
			t.Error(shell, string(raw), err)
		}
	}
	// Permit itself still finds the real program.
	t.Setenv("PATH", WrapperDir(home)+":"+real)
	if got := FindAWS(home); got != filepath.Join(real, "aws") {
		t.Error(got)
	}
	t.Setenv("PATH", WrapperDir(home))
	if got := FindAWS(home); got != "" {
		t.Error(got)
	}
	// Never replace something that is not Permit's link.
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(link, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := InstallWrapper(&out, home, exe); err == nil {
		t.Error("replaced a file")
	}
}
