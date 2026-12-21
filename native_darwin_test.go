package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Opt-in integration test. Exercise the installed sandbox launchers and the
// actual CLI binary without starting a model or reading the user's AWS files.
func TestNativeSandbox(t *testing.T) {
	if os.Getenv("PERMIT_TEST_NATIVE") != "1" {
		t.Skip("build ./permit and set PERMIT_TEST_NATIVE=1 on macOS")
	}
	exe, err := filepath.Abs("permit")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(exe); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	for _, dir := range []string{filepath.Join(home, ".aws"), settingsDir(home)} {
		if err = os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "fixture"), []byte("synthetic"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// Simulate credentials stored outside the usual directory and a second
	// real program earlier on the host PATH.
	external := filepath.Join(home, "external")
	if err = os.WriteFile(external, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(external, filepath.Join(home, ".aws", "credentials")); err != nil {
		t.Fatal(err)
	}
	raw := filepath.Join(home, "aws")
	if err = os.WriteFile(raw, []byte("#!/bin/sh\necho unexpected-host-cli\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", home+":"+os.Getenv("PATH"))
	path, err := os.MkdirTemp("/private/tmp", "permit-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(path)
	if err = os.Symlink(exe, filepath.Join(path, "aws")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	done := make(chan struct{})
	var log strings.Builder
	go func() { defer close(done); broker{demoScope, demoRead}.serve(ctx, root, &log) }()
	defer func() { cancel(); <-done }()
	for _, agent := range []string{"codex", "claude", "sh"} {
		t.Run(agent, func(t *testing.T) {
			base, err := sessionCommand(agent, "", path, home, "demo", true)
			if err != nil {
				t.Fatal(err)
			}
			// Replace the interactive program with a deterministic probe. Reuse
			// the exact permissions and environment from the native launcher.
			var args []string
			if agent == "codex" {
				args = []string{"sandbox", "-P", "permit"}
				for i, a := range base.Args {
					if a == "-c" {
						args = append(args, a, base.Args[i+1])
					}
				}
				args = append(args, "--")
			} else {
				i := slices.Index(base.Args, "-p")
				if i < 0 {
					t.Fatal("no seatbelt profile")
				}
				args = base.Args[1 : i+2 : i+2]
			}
			script := `set -eu
test "$(command -v aws)" = "$PERMIT_SESSION/aws"
for protected in "$1" "$2" "$3"; do
 if /bin/cat "$protected" 2>/dev/null; then exit 10; fi
 if (echo synthetic >> "$protected") 2>/dev/null; then exit 12; fi
done
if "$4" --version 2>/dev/null; then exit 13; fi
if /opt/homebrew/bin/aws --version 2>/dev/null || /usr/local/bin/aws --version 2>/dev/null; then exit 14; fi
aws ecs list-clusters
test "$(aws ecs describe-services --cluster demo --services api --query 'services[0].runningCount' --output text)" = 1
/usr/bin/env -i "$PERMIT_SESSION/aws" ecs service-status --cluster demo
if aws ecs update-service; then exit 11; fi
`
			args = append(args, "/bin/sh", "-c", script, "probe", filepath.Join(home, ".aws", "fixture"), filepath.Join(settingsDir(home), "fixture"), external, raw)
			cmd := exec.CommandContext(ctx, base.Path, args...)
			cmd.Env = base.Env
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "cluster/demo") || !strings.Contains(string(out), "runningCount") || !strings.Contains(string(out), "Permit denied") {
				t.Fatal(err, string(out))
			}
		})
	}
}
