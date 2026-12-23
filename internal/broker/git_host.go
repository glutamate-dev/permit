package broker

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/broker/internal/hostexec"
	"github.com/glutamate-dev/permit/internal/git"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
)

const maxCommitMessage = 64 << 10

// Variables so that tests can exercise the limits.
var maxPushBundle int64 = 64 << 20

var maxFetchBundle int64 = 512 << 20

var gitIdentity = regexp.MustCompile(`^(.+) <([^<>]+)> ([0-9]{1,11}) ([+-][0-9]{4})$`)

var errGitRemote = errors.New("Git remote unavailable. Ask the operator to check the host login, network and repository access")

var errGitMirror = errors.New("Git request failed in the private mirror. Ask the operator to check free space or save a new grant")

var errGitSigning = errors.New("Signing failed. Nothing was pushed. Ask the operator to unlock the signing key on the host, then push again")

var errGitRejected = errors.New("The remote rejected the push. The branch is unchanged. Check its protection rules or run git fetch")

// The mirror is a bare repository in the protected settings directory. It is
// the only repository the host works in after save. Objects from the agent
// arrive as bundles, so hooks and config in the checkout never run here.
type gitMirror struct {
	Grant          git.Grant
	home, exe, dir string
}

func openMirror(home string, g git.Grant) (gitMirror, error) {
	exe, err := session.GitProgram()
	if err != nil {
		return gitMirror{}, err
	}
	if !g.Valid() {
		return gitMirror{}, policy.ErrGrant
	}
	return gitMirror{g, home, exe, filepath.Join(settings.Dir(home), "git", g.Name+".git")}, nil
}

type gitCall struct {
	dir       string
	env       []string
	in        io.Reader
	transport string
}

func (c gitCall) run(ctx context.Context, home, exe string, args ...string) ([]byte, error) {
	fixed := []string{"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "gc.autoDetach=false", "-c", "maintenance.autoDetach=false",
		"-c", "push.followTags=false", "-c", "push.gpgSign=false", "-c", "submodule.recurse=false"}
	cmd := exec.CommandContext(ctx, exe, append(fixed, args...)...)
	cmd.Dir = c.dir
	cmd.Env = append(hostexec.Env(home), "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL="+c.transport)
	if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
		cmd.Env = append(cmd.Env, "SSH_AUTH_SOCK="+sock)
	}
	cmd.Env = append(cmd.Env, c.env...)
	cmd.Stdin = c.in
	// Without a terminal, SSH and GPG fail instead of prompting over the agent.
	// Stop their helpers together with Git on timeout.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	var out bounded.Output
	cmd.Stdout = &out
	err := cmd.Run()
	return out.Buffer.Bytes(), err
}

// Local work in the mirror. No transport is available.
func (m gitMirror) git(ctx context.Context, in string, args ...string) (string, error) {
	out, err := gitCall{dir: m.dir, env: []string{"GIT_DIR=" + m.dir}, in: strings.NewReader(in), transport: "none"}.run(ctx, m.home, m.exe, args...)
	return strings.TrimSpace(string(out)), err
}

func (m gitMirror) remote(ctx context.Context, args ...string) ([]byte, error) {
	return gitCall{dir: m.dir, env: []string{"GIT_DIR=" + m.dir}, transport: strings.Join(git.Transports, ":")}.run(ctx, m.home, m.exe, args...)
}

// Read the checkout's settings once, for the operator to review. These
// commands print values and run no programs from the repository.
func readCheckout(g *git.Grant, home string) error {
	exe, err := session.GitProgram()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	read := func(args ...string) string {
		out, _ := gitCall{dir: g.Workspace, transport: "none"}.run(ctx, home, exe, args...)
		return strings.TrimSuffix(string(out), "\n")
	}
	local := []string{"config", "--file", filepath.Join(g.Workspace, ".git", "config"), "--no-includes", "--get-all"}
	g.URL = read(append(local, "remote."+g.Remote+".url")...)
	if push := read(append(local, "remote."+g.Remote+".pushurl")...); push != "" && push != g.URL {
		return errors.New("The remote has a separate push URL. Permit needs one URL for fetch and push")
	}
	if !git.ValidGitURL(g.URL) {
		return errors.New("Expected one https or ssh URL for the remote, without a password")
	}
	if read("config", "--get", "user.name") == "" || read("config", "--get", "user.email") == "" {
		return errors.New("Set user.name and user.email in your Git config first")
	}
	// Git normalizes names in commits. Pin the result, not the raw setting.
	ident := gitIdentity.FindStringSubmatch(read("var", "GIT_AUTHOR_IDENT"))
	if ident == nil {
		return errors.New("Check user.name and user.email in your Git config")
	}
	g.Author, g.Email = ident[1], ident[2]
	if read("config", "--type=bool", "--get", "commit.gpgSign") == "true" {
		g.Sign = true
		g.SigningKey = read("config", "--get", "user.signingKey")
		g.SigningFormat = read("config", "--get", "gpg.format")
	}
	if !g.Valid() {
		return errors.New("Unsupported Git identity or signing settings")
	}
	return nil
}

// Sessions with the same grant share one mirror. The lock file outlives it.
func (m gitMirror) lock(ctx context.Context) (func(), error) {
	parent := filepath.Dir(m.dir)
	if os.MkdirAll(parent, 0700) != nil {
		return nil, errGitMirror
	}
	f, err := os.OpenFile(strings.TrimSuffix(m.dir, ".git")+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, errGitMirror
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { f.Close() }, nil
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, errGitMirror
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (m gitMirror) create(ctx context.Context) error {
	if os.RemoveAll(m.dir) != nil || os.Mkdir(m.dir, 0700) != nil {
		return errGitMirror
	}
	if _, err := m.git(ctx, "", "init", "--quiet", "--bare", "--template="); err != nil {
		return errGitMirror
	}
	return m.sync(ctx)
}

func (m gitMirror) sync(ctx context.Context) error {
	if _, err := m.remote(ctx, "fetch", "--quiet", "--prune", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", m.Grant.URL, "+refs/heads/*:refs/heads/*"); err != nil {
		return errGitRemote
	}
	return nil
}

// Use exact names from the listing. File lookups can ignore case on macOS.
func (m gitMirror) heads(ctx context.Context) (map[string]string, error) {
	out, err := m.git(ctx, "", "for-each-ref", "--format=%(objectname) %(refname)", "refs/heads/")
	if err != nil {
		return nil, errGitMirror
	}
	heads := map[string]string{}
	for line := range strings.Lines(out) {
		hash, ref, ok := strings.Cut(strings.TrimSpace(line), " refs/heads/")
		if !ok || !git.Hash.MatchString(hash) {
			return nil, errGitMirror
		}
		heads[ref] = hash
	}
	return heads, nil
}
