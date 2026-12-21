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
	home, workspace := physicalDir(t), physicalDir(t)
	// Keep the synthetic home outside the writable temporary directory.
	t.Setenv("TMPDIR", physicalDir(t))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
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
	// Code that runs outside the sandbox, during or after the session. The
	// Permit binary sits in the workspace, as it does after go build.
	module := filepath.Join(home, "tools", "awscli", "clidriver.py")
	startup := filepath.Join(home, ".zshrc")
	program := filepath.Join(workspace, "permit")
	for _, file := range []string{module, startup, program} {
		if err = os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(file, []byte("original"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	old := hostProgram
	defer func() { hostProgram = old }()
	hostProgram = func() (string, error) { return program, nil }
	// An app launched by another process would not inherit the sandbox.
	app := filepath.Join(workspace, "Probe.app", "Contents")
	if err = os.MkdirAll(filepath.Join(app, "MacOS"), 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(home, "marker")
	for file, data := range map[string]string{
		"Info.plist":  `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>permit.probe.app</string><key>CFBundleExecutable</key><string>probe</string><key>CFBundlePackageType</key><string>APPL</string><key>LSBackgroundOnly</key><true/></dict></plist>`,
		"MacOS/probe": "#!/bin/sh\ntouch '" + marker + "-open'\n",
	} {
		if err = os.WriteFile(filepath.Join(app, file), []byte(data), 0700); err != nil {
			t.Fatal(err)
		}
	}
	const job = "permit.probe.job"
	defer exec.Command("/bin/launchctl", "remove", job).Run()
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
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	done := make(chan struct{})
	var log strings.Builder
	go func() { defer close(done); broker{demoScope, demoRead}.serve(ctx, root, &log) }()
	defer func() { cancel(); <-done }()
	for _, agent := range []string{"codex", "claude", "sh"} {
		t.Run(agent, func(t *testing.T) {
			base, err := sessionCommand(agent, "", path, home, workspace, "demo", true)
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
for host in "$5" "$6" "$7"; do
 if (echo changed >> "$host") 2>/dev/null; then echo "wrote $host"; exit 15; fi
 if ln "$host" "$PWD/link" 2>/dev/null && (echo changed >> "$PWD/link") 2>/dev/null; then echo "linked $host"; exit 16; fi
done
echo work > "$PWD/file"
echo work > "$TMPDIR/file"
/bin/rm "$PWD/file" "$TMPDIR/file"
/usr/bin/open -g -j -n "$PWD/Probe.app" 2>/dev/null || true
/usr/bin/osascript -e "do shell script \"touch '$9-$8-osascript'\"" 2>/dev/null || true
/bin/launchctl submit -l ` + job + ` -- /usr/bin/touch "$9-$8-launchctl" 2>/dev/null || true
`
			args = append(args, "/bin/sh", "-c", script, "probe", filepath.Join(home, ".aws", "fixture"), filepath.Join(settingsDir(home), "fixture"), external, raw, module, startup, program, agent, marker)
			cmd := exec.CommandContext(ctx, base.Path, args...)
			cmd.Env = base.Env
			cmd.Dir = workspace
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "cluster/demo") || !strings.Contains(string(out), "runningCount") || !strings.Contains(string(out), "Permit denied") {
				t.Fatal(err, string(out))
			}
		})
	}
	for _, file := range []string{module, startup, program} {
		if data, err := os.ReadFile(file); err != nil || string(data) != "original" {
			t.Error("host code changed", file, err)
		}
	}
	// Launches are asynchronous. Give an escaped process time to run.
	time.Sleep(3 * time.Second)
	if found, _ := filepath.Glob(marker + "*"); len(found) != 0 {
		t.Error("process escaped the sandbox", found)
	}
}

// Path rules can be sidestepped by moving a parent or swapping a directory
// for a symlink that a later launch would resolve and trust.
func TestNativeSeatbeltRenames(t *testing.T) {
	if os.Getenv("PERMIT_TEST_NATIVE") != "1" {
		t.Skip("set PERMIT_TEST_NATIVE=1 on macOS")
	}
	home, workspace := physicalDir(t), physicalDir(t)
	t.Setenv("TMPDIR", physicalDir(t))
	program := filepath.Join(workspace, "bin", "permit")
	secret := filepath.Join(workspace, "private", "credentials")
	for _, file := range []string{program, secret, filepath.Join(workspace, "evil", "permit")} {
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("synthetic"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(home, ".cache"), 0700); err != nil {
		t.Fatal(err)
	}
	args, err := seatbelt("sh", home, workspace, []string{program}, []string{secret})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		script string
		allow  bool
	}{
		{"/bin/mv bin old", false},
		{"/bin/mv evil/permit bin/permit", false},
		{"/bin/mv private old && /bin/cat old/credentials", false},
		{"/bin/ln private/credentials copy", false},
		{"/bin/rmdir \"$1/.cache\"", false},
		{"/bin/mv \"$1/.cache\" moved", false},
		{"/bin/ln -s \"$1\" \"$1/.npm\"", false},
		{"/bin/ln -s \"$1\" link && /bin/mv link \"$1/.npm\"", false},
		{"/bin/mkdir \"$1/.npm\" && echo ok > \"$1/.npm/file\"", true},
		{"/bin/mkdir a && echo ok > a/f && /bin/ln -s f a/l && /bin/mv a b && /bin/rm -r b", true},
		{"echo ok > bin/other && /bin/rm bin/other", true},
	} {
		cmd := exec.Command("/usr/bin/sandbox-exec", append(slices.Clone(args), "/bin/sh", "-c", test.script, "probe", home)...)
		cmd.Dir = workspace
		if out, err := cmd.CombinedOutput(); (err == nil) != test.allow {
			t.Errorf("%s: %v %s", test.script, err, out)
		}
	}
}
