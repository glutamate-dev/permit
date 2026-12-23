package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const gitUsage = `Host commands · use the checkout root for save and run
  permit git save NAME --branch PATTERN [--branch PATTERN ...] [--remote origin]
  permit git list
  permit git show NAME
  permit git run NAME codex|claude|sh [agent options] [task]
  permit git revoke NAME
A pattern is one branch or a prefix such as 'agent/*'. The grant approves every
fast-forward push to those branches without another prompt. The host recreates
new commits with your identity and signs them if commit.gpgSign is enabled.`

const gitClientHelp = `Session commands
git scope
git fetch [REMOTE [BRANCH ...]]
git pull [--ff-only|--rebase] [REMOTE [BRANCH]]
git push [-u] [REMOTE [BRANCH | HEAD | SOURCE:BRANCH]]
Other git commands run locally in the sandbox. Use git help COMMAND for those.
Commit normally without signing. On push the host recreates up to 100 new
commits, signs them if the grant says so and updates your local branch. Commit
hashes change. Force, delete, tag and bulk pushes are blocked.`

var gitTransports = []string{"https", "ssh"}
var gitRemoteName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
var gitBranchName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]*(/[a-zA-Z0-9_][a-zA-Z0-9._-]*)*$`)
var gitHash = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
var gitSCP = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*:[a-zA-Z0-9_~/][a-zA-Z0-9_~./+-]*$`)
var errGitCheckout = errors.New("Use the root of a standard Git checkout. Linked worktrees and submodules are unsupported")

// Everything that authorizes a push lives here. The checkout's own config is
// writable by an agent, so it is read once at save time for human review.
type gitGrant struct {
	Name          string
	Created       time.Time
	Workspace     string
	Remote, URL   string
	Branches      []string
	Author, Email string
	Sign          bool
	SigningKey    string `json:",omitempty"`
	SigningFormat string `json:",omitempty"`
}

func validBranch(s string) bool {
	if len(s) > 200 || !gitBranchName.MatchString(s) || strings.Contains(s, "..") || s == "HEAD" {
		return false
	}
	for _, part := range strings.Split(s, "/") {
		if strings.HasSuffix(part, ".") || strings.HasSuffix(strings.ToLower(part), ".lock") {
			return false
		}
	}
	return true
}

func validGitURL(s string) bool {
	if len(s) > 1024 || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return false
	}
	if filepath.IsAbs(s) {
		// Only tests enable local remotes.
		return slices.Contains(gitTransports, "file")
	}
	if gitSCP.MatchString(s) {
		return true
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" && u.Scheme != "ssh" || u.Hostname() == "" || strings.HasPrefix(u.Hostname(), "-") ||
		strings.Trim(u.Path, "/") == "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	// A saved password would end up in the grant and in process arguments.
	_, password := u.User.Password()
	return !password && !strings.HasPrefix(u.User.Username(), "-")
}

func printable(s string, limit int) bool {
	return len(s) <= limit && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f })
}

func (g gitGrant) valid() bool {
	if !grantName.MatchString(g.Name) || g.Created.IsZero() || !filepath.IsAbs(g.Workspace) || filepath.Clean(g.Workspace) != g.Workspace ||
		!gitRemoteName.MatchString(g.Remote) || !validGitURL(g.URL) || len(g.Branches) == 0 || len(g.Branches) > 8 ||
		g.Author == "" || g.Email == "" || !printable(g.Author, 200) || !printable(g.Email, 200) || strings.ContainsAny(g.Author+g.Email, "<>") ||
		!printable(g.SigningKey, 1024) || !slices.Contains([]string{"", "openpgp", "ssh", "x509"}, g.SigningFormat) {
		return false
	}
	for _, pattern := range g.Branches {
		if !validBranch(strings.TrimSuffix(pattern, "/*")) {
			return false
		}
	}
	return true
}

func (g gitGrant) allows(branch string) bool {
	if !validBranch(branch) {
		return false
	}
	for _, pattern := range g.Branches {
		prefix, wild := strings.CutSuffix(pattern, "*")
		if branch == pattern || wild && strings.HasPrefix(branch, prefix) {
			return true
		}
	}
	return false
}

func (g gitGrant) summary() string {
	signed := "unsigned"
	if g.Sign {
		signed = "signed"
	}
	return fmt.Sprintf("%s · %s · %s · %s", g.Remote, g.URL, strings.Join(g.Branches, " "), signed)
}

func loadGit(home, name string) (gitGrant, error) {
	var g gitGrant
	if readGrant(home, "git", name, &g) != nil || g.Name != name || !g.valid() {
		return gitGrant{}, errGrant
	}
	return g, nil
}

func gitCommand(args []string, w io.Writer) error {
	if dir := clientDir(); dir != "" {
		return gitClient(dir, args, w)
	}
	if len(args) == 0 || slices.Contains([]string{"help", "--help", "-h"}, args[0]) {
		_, err := fmt.Fprintf(w, "%s\n\n%s\n", gitUsage, gitClientHelp)
		return err
	}
	home, cwd, err := localPaths()
	if err != nil {
		return err
	}
	return gitOperator(home, cwd, args, w)
}

func gitOperator(home, cwd string, args []string, w io.Writer) error {
	if len(args) == 1 && args[0] == "list" {
		names, err := grantNames(home, "git")
		if err != nil {
			return err
		}
		for _, name := range names {
			if g, err := loadGit(home, name); err == nil {
				if _, err = fmt.Fprintf(w, "%s · %s · %s\n", name, g.Workspace, g.summary()); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if len(args) < 2 || !grantName.MatchString(args[1]) {
		return usageError(gitUsage)
	}
	name := args[1]
	if args[0] == "save" {
		return saveGit(home, cwd, name, args[2:], w)
	}
	if args[0] != "run" && (len(args) != 2 || args[0] != "show" && args[0] != "revoke") {
		return usageError(gitUsage)
	}
	g, err := loadGit(home, name)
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
		return usageError(gitUsage)
	}
	forward, err := agentArgs(args[2], args[3:])
	if err != nil {
		return err
	}
	if err = checkWorkspace(home, cwd); err != nil {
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
	g := gitGrant{Name: name, Created: time.Now().UTC(), Workspace: cwd}
	f := flag.NewFlagSet("git", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&g.Remote, "remote", "origin", "")
	f.Func("branch", "", func(s string) error {
		if slices.Contains(g.Branches, s) || !validBranch(strings.TrimSuffix(s, "/*")) {
			return errGrant
		}
		g.Branches = append(g.Branches, s)
		return nil
	})
	if f.Parse(args) != nil || f.NArg() != 0 || len(g.Branches) == 0 || len(g.Branches) > 8 || !gitRemoteName.MatchString(g.Remote) {
		return usageError(gitUsage)
	}
	if err := checkWorkspace(home, cwd); err != nil {
		return err
	}
	if !standardCheckout(cwd) {
		return errGitCheckout
	}
	if err := g.readCheckout(home); err != nil {
		return err
	}
	if err := os.MkdirAll(settingsDir(home), 0700); err != nil {
		return errGrant
	}
	path, err := grantFile(home, "git", name)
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
	if err = writeGrant(home, "git", name, g); err != nil {
		os.RemoveAll(m.dir)
		return err
	}
	key := g.SigningKey
	if !g.Sign {
		key = "commit.gpgSign is off"
	} else if key == "" {
		key = "default key"
	}
	_, err = fmt.Fprintf(w, "Saved %s · %s\nIdentity · %s <%s> · %s\nPushes to these branches need no further approval · try permit git run %s sh\n", name, g.summary(), g.Author, g.Email, key, name)
	return err
}

func revokeGit(home string, g gitGrant, w io.Writer) error {
	path, err := grantFile(home, "git", g.Name)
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

type gitSession struct {
	gitMirror
	exchange  *os.Root // The per-session directory shared with the client.
	protected []string
}

func openGitSession(home, cwd string, g gitGrant) (*gitSession, error) {
	want, err := os.Stat(g.Workspace)
	if err != nil {
		return nil, errGitCheckout
	}
	if have, err := os.Stat(cwd); err != nil || !os.SameFile(want, have) {
		return nil, fmt.Errorf("This grant belongs to %s. Start there or save a new grant", g.Workspace)
	}
	if !standardCheckout(cwd) {
		return nil, errGitCheckout
	}
	m, err := openMirror(home, g)
	if err != nil {
		return nil, err
	}
	if st, err := os.Lstat(m.dir); err != nil || !st.IsDir() {
		return nil, errors.New("The private mirror is missing. Revoke the grant and save it again")
	}
	protected, err := resolvePaths(gitCredentials(home))
	if err != nil {
		return nil, err
	}
	return &gitSession{gitMirror: m, protected: protected}, nil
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

// Git runs programs named in these files. The operator's own git commands
// would run them outside the sandbox after the session.
func gitControls(workspace string) []string {
	var paths []string
	for _, name := range []string{"hooks", "config", "config.worktree", "commondir", "modules"} {
		paths = append(paths, filepath.Join(workspace, ".git", name))
	}
	return paths
}

func launchGit(home, cwd, agent string, forward []string, g gitGrant) (result error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, err := openGitSession(home, cwd, g)
	if err != nil {
		return err
	}
	j, err := openSessionJournal(home, cwd, sessionInfo{Agent: agent, Provider: "git"})
	if err != nil {
		return err
	}
	defer func() {
		if err := j.close(result != nil); err != nil {
			result = err
		}
	}()
	mode := sessionOptions{git: s, banner: "Permit · git · " + g.summary() + " · pushes need no further approval · git help\n"}
	return runMediated(ctx, cancel, home, cwd, agent, forward, mode, s.handler(ctx), io.Discard, j)
}

func (s *gitSession) current() bool {
	current, err := loadGit(s.home, s.grant.Name)
	return err == nil && reflect.DeepEqual(s.grant, current)
}

// Requests carry the client's shared Git directory only for comparison. The
// host never opens it.
type gitRequest struct {
	verb, branch, commit, ref, bundle string
	have                              []string
}

func (g gitGrant) parse(args []string) (gitRequest, error) {
	var r gitRequest
	if len(args) < 2 || args[0] != "git" {
		return r, policyError("This session only brokers git fetch and push. Run git help")
	}
	r.verb = args[1]
	if slices.Equal(args, []string{"git", "scope"}) {
		return r, nil
	}
	if r.verb != "fetch" && r.verb != "push" {
		return r, policyError("Only git fetch and push reach the host. Run git help")
	}
	if len(args) < 4 {
		return r, usageError("Run git help")
	}
	if args[2] != g.Remote {
		return r, scopeError("Remote outside this grant. Run git scope")
	}
	if !strings.EqualFold(args[3], filepath.Join(g.Workspace, ".git")) {
		return r, scopeError("Repository outside this grant. Run git scope")
	}
	rest := args[4:]
	if r.verb == "fetch" {
		for _, hash := range rest {
			if !gitHash.MatchString(hash) {
				return r, usageError("Run git help")
			}
		}
		r.have = rest
		return r, nil
	}
	if len(rest) != 2 && len(rest) != 4 || !gitHash.MatchString(rest[1]) {
		return r, usageError("Run git help")
	}
	r.branch, r.commit = rest[0], rest[1]
	if !g.allows(r.branch) {
		return r, scopeError("Branch outside this grant. Run git scope")
	}
	if len(rest) == 4 {
		r.ref, r.bundle = rest[2], rest[3]
		local, branch := strings.CutPrefix(r.ref, "refs/heads/")
		if r.ref != "HEAD" && (!branch || !validBranch(local)) || !bundleName.MatchString(r.bundle) {
			return r, usageError("Use simple branch names. Run git help")
		}
	}
	return r, nil
}

func (s *gitSession) handler(ctx context.Context) requestHandler {
	return func(args []string, j *journal) ([]byte, error) {
		g := s.grant
		var r gitRequest
		var err error
		if !s.current() {
			err = scopeError("Git grant revoked or changed. End this session")
		} else {
			r, err = g.parse(args)
		}
		if err != nil {
			if writeErr := j.decision(args, err); writeErr != nil {
				return nil, writeErr
			}
			return nil, err
		}
		// Only a branch that matches the grant can enter history.
		allow := event{Kind: "allow", Action: "git " + r.verb}
		if r.verb == "push" {
			allow.Git = &gitAudit{Branch: r.branch}
		}
		if err = j.append(allow); err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
		defer cancel()
		switch r.verb {
		case "push":
			reply, err := s.push(ctx, r)
			return j.pushed(reply, err)
		case "fetch":
			return j.outcome(s.fetch(ctx, r.have))
		}
		return j.outcome(json.Marshal(map[string]any{"workspace": g.Workspace, "remote": g.Remote, "url": g.URL, "branches": g.Branches,
			"author": g.Author + " <" + g.Email + ">", "signed": g.Sign, "maxCommits": maxGitCommits}))
	}
}
