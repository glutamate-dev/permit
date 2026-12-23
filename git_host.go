package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const maxGitCommits = 100
const maxCommitMessage = 64 << 10

// Variables so that tests can exercise the limits.
var maxPushBundle int64 = 64 << 20
var maxFetchBundle int64 = 512 << 20

var gitPaths = []string{"/opt/homebrew/bin/git", "/usr/local/bin/git", "/usr/bin/git"}
var bundleName = regexp.MustCompile(`^bundle-[0-9]{1,20}$`)
var gitIdentity = regexp.MustCompile(`^(.+) <([^<>]+)> ([0-9]{1,11}) ([+-][0-9]{4})$`)

var errGitRemote = errors.New("Git remote unavailable. Ask the operator to check the host login, network and repository access")
var errGitMirror = errors.New("Git request failed in the private mirror. Ask the operator to check free space or save a new grant")
var errGitSigning = errors.New("Signing failed. Nothing was pushed. Ask the operator to unlock the signing key on the host, then push again")
var errGitRejected = errors.New("The remote rejected the push. The branch is unchanged. Check its protection rules or run git fetch")
var errGitUnconfirmed = errors.New("Push outcome unconfirmed. Do not push again until git fetch shows whether the remote branch moved")

func gitProgram() (string, error) {
	for _, path := range gitPaths {
		if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() {
			return path, nil
		}
	}
	return "", errors.New("Expected Git from Homebrew or the Xcode command line tools")
}

// The mirror is a bare repository in the protected settings directory. It is
// the only repository the host works in after save. Objects from the agent
// arrive as bundles, so hooks and config in the checkout never run here.
type gitMirror struct {
	grant          gitGrant
	home, exe, dir string
}

func openMirror(home string, g gitGrant) (gitMirror, error) {
	exe, err := gitProgram()
	if err != nil {
		return gitMirror{}, err
	}
	if !g.valid() {
		return gitMirror{}, errGrant
	}
	return gitMirror{g, home, exe, filepath.Join(settingsDir(home), "git", g.Name+".git")}, nil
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
	cmd.Env = append(hostEnv(home), "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL="+c.transport)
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
	var out limitedOutput
	cmd.Stdout = &out
	err := cmd.Run()
	return out.buf.Bytes(), err
}

// Local work in the mirror. No transport is available.
func (m gitMirror) git(ctx context.Context, in string, args ...string) (string, error) {
	out, err := gitCall{dir: m.dir, env: []string{"GIT_DIR=" + m.dir}, in: strings.NewReader(in), transport: "none"}.run(ctx, m.home, m.exe, args...)
	return strings.TrimSpace(string(out)), err
}

func (m gitMirror) remote(ctx context.Context, args ...string) ([]byte, error) {
	return gitCall{dir: m.dir, env: []string{"GIT_DIR=" + m.dir}, transport: strings.Join(gitTransports, ":")}.run(ctx, m.home, m.exe, args...)
}

// Read the checkout's settings once, for the operator to review. These
// commands print values and run no programs from the repository.
func (g *gitGrant) readCheckout(home string) error {
	exe, err := gitProgram()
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
	if !validGitURL(g.URL) {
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
	if !g.valid() {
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
	if _, err := m.remote(ctx, "fetch", "--quiet", "--prune", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", m.grant.URL, "+refs/heads/*:refs/heads/*"); err != nil {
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
		if !ok || !gitHash.MatchString(hash) {
			return nil, errGitMirror
		}
		heads[ref] = hash
	}
	return heads, nil
}

type gitFetchReply struct {
	Branches map[string]string `json:"branches"`
	Bundle   string            `json:"bundle,omitempty"`
}

func (s *gitSession) fetch(ctx context.Context, have []string) ([]byte, error) {
	unlock, err := s.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err = s.sync(ctx); err != nil {
		return nil, err
	}
	var reply gitFetchReply
	if reply.Branches, err = s.heads(ctx); err != nil {
		return nil, err
	}
	// Leave out history the client reports. Ignore commits unknown here.
	known, err := s.git(ctx, strings.Join(have, "\n"), "cat-file", "--batch-check=%(objecttype) %(objectname)")
	if err != nil {
		return nil, errGitMirror
	}
	var exclude strings.Builder
	for line := range strings.Lines(known) {
		if hash, ok := strings.CutPrefix(strings.TrimSpace(line), "commit "); ok && gitHash.MatchString(hash) {
			exclude.WriteString("^" + hash + "\n")
		}
	}
	missing, err := s.git(ctx, exclude.String(), "rev-list", "--max-count=1", "--branches", "--stdin")
	if err != nil {
		return nil, errGitMirror
	}
	if missing != "" {
		if reply.Bundle, err = s.export(ctx, exclude.String(), "--branches"); err != nil {
			return nil, err
		}
	}
	return json.Marshal(reply)
}

// Build the bundle in private, then hand over a finished copy.
func (s *gitSession) export(ctx context.Context, exclude, revision string) (string, error) {
	path := filepath.Join(s.dir, fmt.Sprintf("permit-out-%d", rand.Uint64()))
	defer os.Remove(path)
	if _, err := s.git(ctx, exclude, "bundle", "create", "--quiet", path, revision, "--stdin"); err != nil {
		return "", errGitMirror
	}
	in, err := os.Open(path)
	if err != nil {
		return "", errGitMirror
	}
	defer in.Close()
	if st, err := in.Stat(); err != nil || st.Size() > maxFetchBundle {
		return "", errors.New("The update exceeds 512 MiB. Ask the operator to fetch in this checkout outside Permit")
	}
	name := fmt.Sprintf("bundle-%d", rand.Uint64())
	out, err := s.exchange.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return "", unavailable
	}
	_, err = io.Copy(out, in)
	if out.Close() != nil || err != nil {
		s.exchange.Remove(name)
		return "", unavailable
	}
	return name, nil
}

// Take a private, bounded copy before Git parses anything. Then import with
// object checks, which also verifies that prerequisite commits are known.
func (s *gitSession) receive(ctx context.Context, r gitRequest, ref string) error {
	in, err := s.exchange.OpenFile(r.bundle, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return unavailable
	}
	defer in.Close()
	if st, err := in.Stat(); err != nil || !st.Mode().IsRegular() {
		return unavailable
	}
	path := filepath.Join(s.dir, fmt.Sprintf("permit-in-%d", rand.Uint64()))
	defer os.Remove(path)
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errGitMirror
	}
	n, err := io.Copy(out, io.LimitReader(in, maxPushBundle+1))
	if out.Close() != nil || err != nil {
		return errGitMirror
	}
	if n > maxPushBundle {
		return policyError("Push exceeds 64 MiB. Ask the operator to push it")
	}
	call := gitCall{dir: s.dir, env: []string{"GIT_DIR=" + s.dir}, transport: "file"}
	if _, err = call.run(ctx, s.home, s.exe, "-c", "fetch.fsckObjects=true", "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", path, "+"+r.ref+":"+ref); err != nil {
		return usageError("Could not import these commits. Run git fetch, then push again")
	}
	if got, err := s.git(ctx, "", "rev-parse", "--verify", ref); err != nil || got != r.commit {
		return usageError("The branch moved while pushing. Push again")
	}
	return nil
}

type gitCommit struct {
	tree, author, email, date string
	parents                   []string
	message                   []byte
}

func parseCommit(raw []byte) (gitCommit, bool) {
	var c gitCommit
	header, message, ok := bytes.Cut(raw, []byte("\n\n"))
	if !ok || len(message) > maxCommitMessage || !utf8.Valid(message) || bytes.IndexByte(message, 0) >= 0 {
		return c, false
	}
	c.message = message
	for line := range strings.SplitSeq(string(header), "\n") {
		key, value, _ := strings.Cut(line, " ")
		switch key {
		case "tree":
			c.tree = value
		case "parent":
			if !gitHash.MatchString(value) {
				return c, false
			}
			c.parents = append(c.parents, value)
		case "author":
			ident := gitIdentity.FindStringSubmatch(value)
			if ident == nil {
				return c, false
			}
			c.author, c.email, c.date = ident[1], ident[2], "@"+ident[3]+" "+ident[4]
		case "encoding":
			if !strings.EqualFold(value, "utf-8") {
				return c, false
			}
		}
	}
	return c, gitHash.MatchString(c.tree) && c.author != ""
}

// Create a new commit from checked fields. Signatures, committer and unknown
// headers from the agent's commit are dropped.
func (m gitMirror) recreate(ctx context.Context, c gitCommit, moved map[string]string) (string, error) {
	g := m.grant
	var args []string
	if g.SigningFormat != "" {
		args = append(args, "-c", "gpg.format="+g.SigningFormat)
	}
	args = append(args, "commit-tree")
	if g.Sign {
		args = append(args, "-S"+g.SigningKey)
	}
	for _, parent := range c.parents {
		if next, ok := moved[parent]; ok {
			parent = next
		}
		args = append(args, "-p", parent)
	}
	env := []string{"GIT_DIR=" + m.dir, "GIT_AUTHOR_NAME=" + g.Author, "GIT_AUTHOR_EMAIL=" + g.Email, "GIT_AUTHOR_DATE=" + c.date,
		"GIT_COMMITTER_NAME=" + g.Author, "GIT_COMMITTER_EMAIL=" + g.Email}
	out, err := gitCall{dir: m.dir, env: env, in: bytes.NewReader(c.message), transport: "none"}.run(ctx, m.home, m.exe, append(args, "-F", "-", c.tree)...)
	hash := strings.TrimSpace(string(out))
	if err != nil || !gitHash.MatchString(hash) {
		if g.Sign {
			return "", errGitSigning
		}
		return "", errGitMirror
	}
	return hash, nil
}

type gitPushReply struct {
	Branch  string `json:"branch"`
	Old     string `json:"old"`
	New     string `json:"new"`
	Commits int    `json:"commits"`
	Signed  bool   `json:"signed"`
	Changed bool   `json:"changed"`
	Bundle  string `json:"bundle,omitempty"`
}

func (s *gitSession) push(ctx context.Context, r gitRequest) (*gitPushReply, error) {
	unlock, err := s.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err = s.sync(ctx); err != nil {
		return nil, err
	}
	heads, err := s.heads(ctx)
	if err != nil {
		return nil, err
	}
	if r.bundle != "" {
		ref := fmt.Sprintf("refs/permit/in-%d", rand.Uint64())
		defer s.git(context.WithoutCancel(ctx), "", "update-ref", "-d", ref)
		if err = s.receive(ctx, r, ref); err != nil {
			return nil, err
		}
	}
	if kind, err := s.git(ctx, "", "cat-file", "-t", r.commit); err != nil || kind != "commit" {
		return nil, usageError("The remote no longer has this history. Run git fetch, then push again")
	}
	tip := heads[r.branch]
	if tip != "" {
		if _, err = s.git(ctx, "", "merge-base", "--is-ancestor", tip, r.commit); err != nil {
			return nil, usageError("The remote branch has other commits. Run git pull --rebase, then push again. Force pushes are blocked")
		}
	}
	reply := &gitPushReply{Branch: r.branch, Old: r.commit, New: r.commit}
	if tip == r.commit {
		return reply, nil
	}
	list, err := s.git(ctx, "", "rev-list", "--topo-order", "--reverse", fmt.Sprintf("--max-count=%d", maxGitCommits+1), r.commit, "--not", "--branches")
	if err != nil {
		return nil, errGitMirror
	}
	added := strings.Fields(list)
	if len(added) > maxGitCommits {
		return nil, policyError("Push has more than 100 new commits. Run git fetch, or ask the operator to push it")
	}
	// Check the whole range before asking for the first signature.
	commits := make([]gitCommit, len(added))
	for i, hash := range added {
		raw, err := gitCall{dir: s.dir, env: []string{"GIT_DIR=" + s.dir}, transport: "none"}.run(ctx, s.home, s.exe, "cat-file", "commit", hash)
		c, ok := parseCommit(raw)
		if err != nil || !ok {
			return nil, usageError("Use UTF-8 commit messages up to 64 KiB, then push again")
		}
		if c.author != s.grant.Author || c.email != s.grant.Email {
			return nil, scopeError("New commits must use the author in git scope")
		}
		commits[i] = c
	}
	moved := map[string]string{}
	base := map[string]bool{}
	for i, c := range commits {
		for _, parent := range c.parents {
			if moved[parent] == "" {
				base[parent] = true
			}
		}
		if moved[added[i]], err = s.recreate(ctx, c, moved); err != nil {
			return nil, err
		}
	}
	if len(added) > 0 {
		reply.New = moved[r.commit]
		reply.Commits, reply.Signed = len(added), s.grant.Sign
		ref := fmt.Sprintf("refs/permit/out-%d", rand.Uint64())
		if _, err = s.git(ctx, "", "update-ref", ref, reply.New); err != nil {
			return nil, errGitMirror
		}
		defer s.git(context.WithoutCancel(ctx), "", "update-ref", "-d", ref)
		var exclude strings.Builder
		for hash := range base {
			exclude.WriteString("^" + hash + "\n")
		}
		// Prepare the reply first. After the push only a lost message remains.
		if reply.Bundle, err = s.export(ctx, exclude.String(), ref); err != nil {
			return nil, err
		}
	}
	// Signing can wait for the operator. Honor a revocation in the meantime.
	if !s.current() {
		err = scopeError("Git grant revoked or changed. End this session")
	} else if ctx.Err() != nil {
		err = errGitSigning
	} else {
		err = s.publish(ctx, r.branch, reply.New)
	}
	if err != nil {
		if reply.Bundle != "" {
			s.exchange.Remove(reply.Bundle)
		}
		return nil, err
	}
	reply.Changed = true
	// The next sync repairs this ref if the update fails.
	s.git(context.WithoutCancel(ctx), "", "update-ref", "refs/heads/"+r.branch, reply.New)
	return reply, nil
}

// One attempt, never forced. Git compares against the branch that the remote
// advertises at that moment, so a concurrent push is rejected as well.
func (m gitMirror) publish(ctx context.Context, branch, hash string) error {
	ref := "refs/heads/" + branch
	out, err := m.remote(ctx, "push", "--porcelain", "--no-verify", "--no-follow-tags", "--no-signed", "--recurse-submodules=no", m.grant.URL, hash+":"+ref)
	if err == nil {
		return nil
	}
	for line := range strings.Lines(string(out)) {
		if fields := strings.Split(line, "\t"); len(fields) == 3 && fields[0] == "!" && (strings.HasPrefix(fields[2], "[rejected]") || strings.HasPrefix(fields[2], "[remote rejected]")) {
			return errGitRejected
		}
	}
	// The connection can fail after the remote accepted the update.
	check, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	out, err = m.remote(check, "ls-remote", m.grant.URL, ref)
	if err == nil && slices.Contains(strings.Split(strings.TrimSpace(string(out)), "\n"), hash+"\t"+ref) {
		return nil
	}
	return errGitUnconfirmed
}
