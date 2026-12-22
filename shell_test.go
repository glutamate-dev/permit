package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestNativeShellFunctions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Permit user's bin")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nprintf '<%s>\\n' \"$@\"\nexit 17\n"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, agent := range []string{"codex", "claude"} {
		if err := os.WriteFile(filepath.Join(dir, agent), []byte("#!/bin/sh\necho unprotected\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, shell := range []string{"bash", "zsh"} {
		for _, demo := range []bool{false, true} {
			t.Run(shell, func(t *testing.T) {
				exe, err := exec.LookPath(shell)
				if err != nil {
					t.Skip(err)
				}
				var init bytes.Buffer
				if err := localShellInit(&init, path, demo); err != nil {
					t.Fatal(err)
				}
				for _, agent := range []string{"codex", "claude"} {
					argv := []string{"-f", "-c", init.String() + "\n" + agent + " \"$@\"", "test", "--model", "m", "two words; $HOME", ""}
					cmd := exec.Command(exe, argv...)
					cmd.Env = []string{"PATH=" + dir}
					out, err := cmd.CombinedOutput()
					var exit *exec.ExitError
					expected := "<local>\n"
					if demo {
						expected += "<--demo>\n"
					}
					expected += "<" + agent + ">\n<--model>\n<m>\n<two words; $HOME>\n<>\n"
					if !errors.As(err, &exit) || exit.ExitCode() != 17 || string(out) != expected {
						t.Fatal(err, string(out), init.String())
					}
				}
			})
		}
	}
}

func TestAgentWorkflowArguments(t *testing.T) {
	for _, tc := range []struct {
		agent       string
		input, want []string
	}{
		{"codex", nil, nil},
		{"codex", []string{"--model=m", "tell me why"}, []string{"--model", "m", "--", "tell me why"}},
		{"codex", []string{"resume", "--last"}, []string{"resume", "--last"}},
		{"codex", []string{"resume", "ID", "task"}, []string{"resume", "--", "ID", "task"}},
		{"codex", []string{"exec", "--json", "task"}, []string{"exec", "--json", "--", "task"}},
		{"codex", []string{"--", "--sandbox"}, []string{"--", "--sandbox"}},
		{"claude", []string{"--continue", "task"}, []string{"--continue", "--", "task"}},
		{"claude", []string{"-r", "my session", "-p", "task"}, []string{"-r", "my session", "-p", "--", "task"}},
		{"claude", []string{"--model", "opus", "--output-format=json", "-p", "ask"}, []string{"--model", "opus", "--output-format", "json", "-p", "--", "ask"}},
	} {
		got, err := agentArgs(tc.agent, tc.input)
		if err != nil || !slices.Equal(got, tc.want) {
			t.Fatal(tc.input, got, err)
		}
	}
	for _, line := range []string{
		"codex --dangerously-bypass-approvals-and-sandbox", "codex task -c config=bad",
		"codex --sandbox=danger-full-access", "codex --remote URL", "codex -C elsewhere",
		"codex resume --config secret", "codex --model --dangerously-bypass-approvals-and-sandbox",
		"codex exec -a always", "codex --add-dir path", "codex --profile other",
		"claude --resume=--dangerously-skip-permissions", "claude --settings path", "claude --dangerously-skip-permissions",
		"claude --permission-mode bypassPermissions", "claude --allow-dangerously-skip-permissions",
		"claude --worktree", "sh -c", "codex login", "claude auth", "codex app", "claude update", "codex exec resume",
	} {
		args := strings.Fields(line)
		if _, err := agentArgs(args[0], args[1:]); err == nil {
			t.Errorf("accepted %s", line)
		}
	}
}

func TestCheckoutLaunchScope(t *testing.T) {
	home := physicalDir(t)
	repo := filepath.Join(home, "repo")
	sub := filepath.Join(repo, "src")
	if err := os.MkdirAll(sub, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := settings(home, repo, &testScope); err != nil {
		t.Fatal(err)
	}
	got, err := launchScope(home, sub)
	if err != nil || got != testScope {
		t.Fatal(got, err)
	}
	if err := os.WriteFile(filepath.Join(sub, ".git"), []byte("gitdir: ../other"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := launchScope(home, sub); !errors.Is(err, errNoSettings) {
		t.Fatal(err)
	}
	if _, err := settings(home, sub, &demoScope); err != nil {
		t.Fatal(err)
	}
	got, err = launchScope(home, sub)
	if err != nil || got != demoScope {
		t.Fatal(got, err)
	}
}
