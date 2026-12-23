package broker

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/git"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
)

func GitHost(home, cwd string, args []string, w io.Writer) error {
	if len(args) == 1 && args[0] == "list" {
		names, err := settings.GrantNames(home, "git")
		if err != nil {
			return err
		}
		for _, name := range names {
			if g, err := settings.LoadGit(home, name); err == nil {
				if _, err = fmt.Fprintf(w, "%s · %s · %s\n", name, g.Workspace, g.Summary()); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if len(args) < 2 || !policy.GrantName.MatchString(args[1]) {
		return policy.UsageError(git.Usage)
	}
	name := args[1]
	if args[0] == "save" {
		return saveGit(home, cwd, name, args[2:], w)
	}
	if args[0] != "run" && (len(args) != 2 || args[0] != "show" && args[0] != "revoke") {
		return policy.UsageError(git.Usage)
	}
	var g git.Grant
	var err error
	if args[0] == "revoke" {
		g, err = settings.GitForRevocation(home, name)
	} else {
		g, err = settings.LoadGit(home, name)
	}
	if err != nil {
		return err
	}
	switch args[0] {
	case "show":
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(g)
	case "revoke":
		return revokeGit(home, g, w)
	}
	if len(args) < 3 {
		return policy.UsageError(git.Usage)
	}
	forward, err := session.AgentArgs(args[2], args[3:])
	if err != nil {
		return err
	}
	if err = session.CheckWorkspace(home, cwd); err != nil {
		return err
	}
	return launchGit(home, cwd, args[2], forward, g)
}

func standardCheckout(dir string) bool {
	st, err := os.Lstat(filepath.Join(dir, ".git"))
	if err != nil || !st.IsDir() {
		return false
	}
	_, err = os.Lstat(filepath.Join(dir, ".git", "commondir"))
	return os.IsNotExist(err)
}

func saveGit(home, cwd, name string, args []string, w io.Writer) error {
	g := git.Grant{Name: name, Created: time.Now().UTC(), Workspace: cwd}
	f := flag.NewFlagSet("git", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&g.Remote, "remote", "origin", "")
	f.Func("branch", "", func(s string) error {
		if slices.Contains(g.Branches, s) || !git.ValidBranch(strings.TrimSuffix(s, "/*")) {
			return policy.ErrGrant
		}
		g.Branches = append(g.Branches, s)
		return nil
	})
	if f.Parse(args) != nil || f.NArg() != 0 || len(g.Branches) == 0 || len(g.Branches) > 8 || !git.RemoteName.MatchString(g.Remote) {
		return policy.UsageError(git.Usage)
	}
	if err := session.CheckWorkspace(home, cwd); err != nil {
		return err
	}
	if !standardCheckout(cwd) {
		return git.ErrGitCheckout
	}
	if err := readCheckout(&g, home); err != nil {
		return err
	}
	if err := settings.CheckDir(home, true); err != nil {
		return policy.ErrGrant
	}
	path, err := settings.GrantFile(home, "git", name)
	if err != nil {
		return err
	}
	if _, err = os.Lstat(path); !os.IsNotExist(err) {
		return fmt.Errorf("Grant already exists. Review it with permit git show %s or choose a new name", name)
	}
	m, err := openMirror(home, g)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	unlock, err := m.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	fmt.Fprintf(w, "Copying %s to a private mirror to check your login\n", g.URL)
	if err = m.create(ctx); err != nil {
		os.RemoveAll(m.dir)
		return err
	}
	if err = settings.SaveGit(home, g); err != nil {
		os.RemoveAll(m.dir)
		return err
	}
	key := g.SigningKey
	if !g.Sign {
		key = "commit.gpgSign is off"
	} else if key == "" {
		key = "default key"
	}
	_, err = fmt.Fprintf(w, "Saved %s · %s\nIdentity · %s <%s> · %s\nPushes to these branches need no further approval · try permit git run %s sh\n", name, g.Summary(), g.Author, g.Email, key, name)
	return err
}

func revokeGit(home string, g git.Grant, w io.Writer) error {
	path, err := settings.GrantFile(home, "git", g.Name)
	if err != nil {
		return err
	}
	if err = os.Remove(path); err != nil {
		return err
	}
	if _, err = fmt.Fprintln(w, "Revoked", g.Name, "· an authorized push may finish"); err != nil {
		return err
	}
	m, err := openMirror(home, g)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	unlock, err := m.lock(ctx)
	if err != nil {
		return fmt.Errorf("The grant is revoked. Its mirror is still in use. Delete it later at %s", m.dir)
	}
	defer unlock()
	return os.RemoveAll(m.dir)
}

type GitSession struct {
	gitMirror
	exchange  *os.Root // The per-session directory shared with the client.
	Protected []string
}

func openGitSession(home, cwd string, g git.Grant) (*GitSession, error) {
	want, err := os.Stat(g.Workspace)
	if err != nil {
		return nil, git.ErrGitCheckout
	}
	if have, err := os.Stat(cwd); err != nil || !os.SameFile(want, have) {
		return nil, fmt.Errorf("This grant belongs to %s. Start there or save a new grant", g.Workspace)
	}
	if !standardCheckout(cwd) {
		return nil, git.ErrGitCheckout
	}
	m, err := openMirror(home, g)
	if err != nil {
		return nil, err
	}
	if st, err := os.Lstat(m.dir); err != nil || !st.IsDir() {
		return nil, errors.New("The private mirror is missing. Revoke the grant and save it again")
	}
	protected, err := session.ResolvePaths(gitCredentials(home))
	if err != nil {
		return nil, err
	}
	return &GitSession{gitMirror: m, Protected: protected}, nil
}

// Known places where a sandboxed process could pick up a push credential.
func gitCredentials(home string) []string {
	var paths []string
	for _, name := range []string{".ssh", ".gnupg", ".git-credentials", ".config/git/credentials", ".config/gh", ".netrc"} {
		paths = append(paths, filepath.Join(home, name))
	}
	if sock := os.Getenv("SSH_AUTH_SOCK"); filepath.IsAbs(sock) {
		paths = append(paths, filepath.Clean(sock))
	}
	for _, dir := range []string{"/opt/homebrew/bin", "/opt/homebrew/opt/git/libexec/git-core", "/usr/local/bin", "/usr/local/opt/git/libexec/git-core",
		"/Library/Developer/CommandLineTools/usr/libexec/git-core", "/Applications/Xcode.app/Contents/Developer/usr/libexec/git-core"} {
		helper := filepath.Join(dir, "git-credential-osxkeychain")
		if _, err := os.Stat(helper); err == nil {
			paths = append(paths, helper)
		}
	}
	return paths
}

func launchGit(home, cwd, agent string, forward []string, g git.Grant) (result error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, err := openGitSession(home, cwd, g)
	if err != nil {
		return err
	}
	j, err := audit.OpenSession(home, cwd, audit.SessionInfo{Agent: agent, Provider: "git", Effective: audit.Evidence(g.Rules("session"))})
	if err != nil {
		return err
	}
	defer func() {
		if err := j.Close(result != nil); err != nil {
			result = err
		}
	}()
	mode := session.Options{Git: gitAccess(s), Banner: "Permit · git · " + g.Summary() + " · pushes need no further approval · git help\n"}
	return runMediated(ctx, cancel, home, cwd, agent, forward, mode, s.handler(ctx), io.Discard, j)
}

func (s *GitSession) current() bool {
	current, err := settings.LoadGit(s.home, s.Grant.Name)
	return err == nil && reflect.DeepEqual(s.Grant, current)
}

func (s *GitSession) handler(ctx context.Context) requestHandler {
	return (binding{ctx: ctx, git: s, grants: access.Grants{Git: &s.Grant}}).handle
}

func (b binding) runGit(r git.Request, t *audit.Trace, out *audit.Outcome) ([]byte, error) {
	s := b.git
	g := s.Grant
	ctx, cancel := context.WithTimeout(b.ctx, 4*time.Minute)
	defer cancel()
	switch r.Verb {
	case "push":
		var reply *git.PushReply
		err := t.Call("git push", func() error {
			var err error
			reply, err = s.push(ctx, r)
			return err
		})
		if err != nil {
			return nil, err
		}
		if reply.Changed {
			out.Git = &audit.Git{Branch: r.Branch, Commit: reply.New, Commits: reply.Commits}
		} else {
			out.Status = "unchanged"
		}
		return json.Marshal(reply)
	case "fetch":
		var reply *git.FetchReply
		err := t.Call("git fetch", func() error {
			var err error
			reply, err = s.fetch(ctx, r.Have)
			return err
		})
		if err != nil {
			return nil, err
		}
		for _, branch := range slices.Sorted(maps.Keys(reply.Branches)) {
			if git.ValidBranch(branch) {
				out.Returned = append(out.Returned, policy.Resource{Kind: "branch", Name: branch})
			}
		}
		return json.Marshal(reply)
	}
	return json.Marshal(map[string]any{"workspace": g.Workspace, "remote": g.Remote, "url": g.URL, "branches": g.Branches,
		"author": g.Author + " <" + g.Email + ">", "signed": g.Sign, "maxCommits": git.MaxCommits})
}
