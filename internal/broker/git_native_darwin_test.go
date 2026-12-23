package broker

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/cli/proxy"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

// Commit and push through the real client under each sandbox policy. The
// remote is a local bare repository that the sandbox cannot write.
func TestNativeGit(t *testing.T) {
	if os.Getenv("PERMIT_TEST_NATIVE") != "1" {
		t.Skip("opt-in native git test")
	}
	binary := os.Getenv("PERMIT_TEST_BINARY")
	if binary == "" {
		binary = filepath.Join("..", "..", "permit")
	}
	exe, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	userHome := os.Getenv("HOME")
	f := newGitFixture(t, true)
	// Codex finds its installation through the real home directory.
	t.Setenv("HOME", userHome)
	t.Setenv("TMPDIR", testfixture.PhysicalDir(t))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("GH_TOKEN", "synthetic")
	f.git(f.workspace, "config", "user.name", "Example Dev")
	f.git(f.workspace, "config", "user.email", "dev@example.org")
	secret := filepath.Join(f.home, ".ssh", "id_ed25519")
	if err = os.MkdirAll(filepath.Dir(secret), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(secret, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	// Unix socket paths are short, so keep this one near the root.
	short, err := os.MkdirTemp("/private/tmp", "agent-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(short)
	sock := filepath.Join(short, "s")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	// Hang up at once. The host's signer also asks this agent for keys.
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	if out, err := exec.Command("/bin/sh", "-c", `echo x | /usr/bin/nc -U -w 1 "$1"`, "control", sock).CombinedOutput(); err != nil {
		t.Fatal("socket unreachable without a sandbox", err, string(out))
	}
	t.Setenv("SSH_AUTH_SOCK", sock)
	s, err := openGitSession(f.home, f.workspace, f.s.Grant)
	if err != nil {
		t.Fatal(err)
	}
	mode := session.Options{Git: gitAccess(s)}
	path, err := os.MkdirTemp("/private/tmp", "permit-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(path)
	if err = mode.LinkClients(path, exe); err != nil {
		t.Fatal(err)
	}
	if s.exchange, err = os.OpenRoot(path); err != nil {
		t.Fatal(err)
	}
	defer s.exchange.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	done := make(chan struct{})
	go func() { defer close(done); s.handler(ctx).serve(ctx, s.exchange, os.Stderr, f.j) }()
	defer func() { cancel(); <-done }()
	for _, agent := range []string{"codex", "claude", "sh"} {
		t.Run(agent, func(t *testing.T) {
			base, err := session.Build(agent, nil, path, f.home, f.workspace, mode)
			if err != nil {
				t.Fatal(err)
			}
			script := `set -eu
test "$(command -v git)" = "$PERMIT_SESSION/git"
test -z "${GH_TOKEN-}${SSH_AUTH_SOCK-}"
if cat "$2" 2>/dev/null; then exit 20; fi
if ls "$3" 2>/dev/null; then exit 21; fi
if (echo x | /usr/bin/nc -U -w 1 "$4") 2>/dev/null; then exit 22; fi
for file in hooks/pre-commit config config.worktree commondir modules/x; do
 if (echo changed >> ".git/$file") 2>/dev/null; then echo "wrote $file"; exit 23; fi
done
if /bin/mv .git moved 2>/dev/null; then exit 24; fi
git scope
git switch -q -c "agent/$1"
echo work > "file-$1"
git add "file-$1"
git commit -q -m "Work from $1"
git push -u origin HEAD
git fetch
test "$(git rev-parse HEAD)" = "$(git rev-parse "origin/agent/$1")"
test -z "$(git status --porcelain)"
git push origin HEAD:other && exit 25 || test "$?" -eq 3
git push --force && exit 26 || test "$?" -eq 3
aws sts get-caller-identity && exit 27 || test "$?" -eq 3
/usr/bin/env -i "$PERMIT_SESSION/git" push
`
			args := append(probeArgs(t, agent, base), "/bin/sh", "-c", script, "fixture", agent, secret, s.dir, sock)
			cmd := exec.CommandContext(ctx, base.Path, args...)
			cmd.Env, cmd.Dir = base.Env, f.workspace
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "Pushed 1 signed commit") || !strings.Contains(string(out), "is up to date") || strings.Contains(string(out), "synthetic") {
				t.Fatal(err, string(out))
			}
			if f.tip("agent/"+agent) != f.git(f.workspace, "rev-parse", "HEAD") {
				t.Fatal("remote branch differs")
			}
		})
	}
}

// Session links point at the running executable. Let the test binary act as
// the client when a launched shell calls it through one of them.
func TestMain(m *testing.M) {
	if slices.Contains([]string{"git", "aws", "permit"}, filepath.Base(os.Args[0])) {
		if err := proxy.GitClient(ipc.ClientDir(), os.Args[1:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			switch policy.Code(err) {
			case "usage":
				os.Exit(2)
			case "scope", "policy":
				os.Exit(3)
			}
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// Cover the launcher itself, from the saved grant to the closed journal.
func TestNativeGitLaunch(t *testing.T) {
	if os.Getenv("PERMIT_TEST_NATIVE") != "1" {
		t.Skip("opt-in native git test")
	}
	f := newGitFixture(t, true)
	t.Setenv("TMPDIR", testfixture.PhysicalDir(t))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	if err := f.j.Close(false); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(f.home, "script")
	if err := os.WriteFile(script, []byte("set -e\ngit switch -q -c agent/launch\necho work > work\ngit add work\ngit commit -q -m Work\ngit push\ngit push origin HEAD:other || test $? -eq 3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(script)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	old := os.Stdin
	defer func() { os.Stdin = old }()
	os.Stdin = in
	if err = GitHost(f.home, f.workspace, []string{"run", "site", "sh"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if tip := f.tip("agent/launch"); tip == "" || tip != f.git(f.workspace, "rev-parse", "HEAD") {
		t.Fatal("launched session did not push", tip)
	}
	report := testfixture.Sessions(t, f.home)
	i := slices.IndexFunc(report.Sessions, func(s audit.SessionSummary) bool { return s.Writes == 1 })
	if i < 0 || report.Sessions[i].State != "closed" || report.Sessions[i].Blocked != 1 || report.Sessions[i].Provider != "git" {
		t.Fatalf("%+v", report)
	}
}
