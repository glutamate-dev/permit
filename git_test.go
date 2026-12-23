package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type gitFixture struct {
	t                                *testing.T
	home, workspace, remote, session string
	s                                *gitSession
	j                                *journal
	handle                           requestHandler
}

func (f *gitFixture) git(dir string, args ...string) string {
	f.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		f.t.Fatal(args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func (f *gitFixture) commit(name string) string {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.workspace, name), []byte(name), 0600); err != nil {
		f.t.Fatal(err)
	}
	f.git(f.workspace, "add", name)
	f.git(f.workspace, "-c", "commit.gpgSign=false", "commit", "-q", "-m", "Add "+name)
	return f.git(f.workspace, "rev-parse", "HEAD")
}

// Run the client code against the real host handler and file transport.
func (f *gitFixture) client(args ...string) (string, error) {
	f.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); f.handle.serve(ctx, f.s.exchange, io.Discard, f.j) }()
	defer func() { cancel(); <-done }()
	var out bytes.Buffer
	err := gitClient(f.session, args, &out)
	if left, _ := filepath.Glob(filepath.Join(f.session, "bundle-*")); len(left) != 0 {
		f.t.Error("left bundles behind", args, left)
	}
	return out.String(), err
}

func (f *gitFixture) mustClient(args ...string) string {
	f.t.Helper()
	out, err := f.client(args...)
	if err != nil {
		f.t.Fatal(args, err, out)
	}
	return out
}

func (f *gitFixture) tip(branch string) string {
	f.t.Helper()
	return f.git(f.remote, "for-each-ref", "--format=%(objectname)", "refs/heads/"+branch)
}

// A local bare remote, a synthetic identity and a throwaway signing key.
func newGitFixture(t *testing.T, sign bool) *gitFixture {
	t.Helper()
	old := gitTransports
	gitTransports = []string{"file"}
	t.Cleanup(func() { gitTransports = old })
	f := &gitFixture{t: t, home: physicalDir(t), workspace: physicalDir(t), remote: physicalDir(t), session: physicalDir(t)}
	for _, name := range []string{"GIT_DIR", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_COUNT", "SSH_AUTH_SOCK", "PERMIT_SESSION", "PERMIT_GIT_REMOTE"} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	t.Setenv("HOME", f.home)
	config := "[user]\n\tname = Example Dev\n\temail = dev@example.org\n[init]\n\tdefaultBranch = main\n"
	if sign {
		key := filepath.Join(f.home, "key")
		if out, err := exec.Command("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
		public, err := os.ReadFile(key + ".pub")
		if err != nil {
			t.Fatal(err)
		}
		signers := filepath.Join(f.home, "signers")
		if err = os.WriteFile(signers, []byte("dev@example.org "+string(public)), 0600); err != nil {
			t.Fatal(err)
		}
		config += "\tsigningKey = x\n[user]\n\tsigningKey = " + key + "\n[commit]\n\tgpgSign = true\n[gpg]\n\tformat = ssh\n[gpg \"ssh\"]\n\tallowedSignersFile = " + signers + "\n"
	}
	if err := os.WriteFile(filepath.Join(f.home, ".gitconfig"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	f.git(f.remote, "init", "-q", "--bare")
	f.git(f.workspace, "init", "-q")
	f.git(f.workspace, "remote", "add", "origin", f.remote)
	f.commit("first")
	f.git(f.workspace, "push", "-q", "origin", "main")
	var out bytes.Buffer
	if err := gitOperator(f.home, f.workspace, []string{"save", "site", "--branch", "main", "--branch", "agent/*"}, &out); err != nil {
		t.Fatal(err, out.String())
	}
	g, err := loadGit(f.home, "site")
	if err != nil {
		t.Fatal(err)
	}
	if f.s, err = openGitSession(f.home, f.workspace, g); err != nil {
		t.Fatal(err)
	}
	if f.s.exchange, err = os.OpenRoot(f.session); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.s.exchange.Close() })
	if f.j, err = openSessionJournal(f.home, f.workspace, sessionInfo{Provider: "git", Agent: "sh"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.j.file.Close() })
	f.handle = f.s.handler(context.Background())
	t.Chdir(f.workspace)
	return f
}

func TestGitGrant(t *testing.T) {
	g := gitGrant{Name: "site", Created: time.Now(), Workspace: "/work/site", Remote: "origin", URL: "git@example.org:team/site.git", Branches: []string{"main", "agent/*"}, Author: "Dev", Email: "dev@example.org"}
	if !g.valid() {
		t.Fatal("rejected a valid grant")
	}
	for branch, want := range map[string]bool{"main": true, "agent/a": true, "agent/a/b": true, "agent": false, "agent/": false, "agents/a": false, "Main": false, "main2": false,
		"agent/..": false, "agent/a..b": false, "agent/.a": false, "agent/a.lock": false, "agent/a b": false, "agent/-a": false, "agent/*": false, "HEAD": false, "": false, "agent/a:main": false, "agent/a\nb": false} {
		if g.allows(branch) != want {
			t.Errorf("%q: want %t", branch, want)
		}
	}
	for url, want := range map[string]bool{"https://example.org/a.git": true, "https://user@example.org/a": true, "ssh://git@example.org:2222/a": true, "git@example.org:a/b.git": true,
		"https://user:secret@example.org/a": false, "http://example.org/a": false, "git://example.org/a": false, "ext::sh -c true": false, "file:///tmp/a": false, "/tmp/a": false, "../a": false,
		"-oProxyCommand=x@example.org:a": false, "git@-oProxyCommand=x:a": false, "ssh://-oProxyCommand=x/a": false, "ssh://-x@example.org/a": false, "https://example.org": false, "https://example.org/a?x=1": false, "": false} {
		if validGitURL(url) != want {
			t.Errorf("%q: want %t", url, want)
		}
	}
	hash := strings.Repeat("a", 40)
	for _, c := range []struct{ request, code string }{
		{"git scope", ""},
		{"git fetch origin /work/site/.git " + hash, ""},
		{"git push origin /work/site/.git main " + hash, ""},
		{"git push origin /work/site/.git agent/x " + hash + " HEAD bundle-1", ""},
		{"git push origin /work/site/.git other " + hash, "scope"},
		{"git push upstream /work/site/.git main " + hash, "scope"},
		{"git push origin /work/other/.git main " + hash, "scope"},
		{"git fetch origin /work/site/.git --upload-pack=x", "usage"},
		{"git push origin /work/site/.git main HEAD", "usage"},
		{"git push origin /work/site/.git main " + hash + " HEAD ../bundle-1", "usage"},
		{"git push origin /work/site/.git main " + hash + " refs/tags/v1 bundle-1", "usage"},
		{"git push --force", "usage"},
		{"git config --list", "policy"},
		{"git", "policy"},
		{"ecs list-clusters", "policy"},
	} {
		_, err := g.parse(strings.Fields(c.request))
		if code := requestCode(err); err == nil && c.code != "" || err != nil && code != c.code {
			t.Errorf("%s: %v", c.request, err)
		}
	}
}

func TestGitSaveReview(t *testing.T) {
	f := newGitFixture(t, true)
	g := f.s.grant
	if g.URL != f.remote || g.Author != "Example Dev" || g.Email != "dev@example.org" || !g.Sign || g.SigningFormat != "ssh" || g.SigningKey != filepath.Join(f.home, "key") {
		t.Fatalf("%+v", g)
	}
	for _, args := range [][]string{{"list"}, {"show", "site"}} {
		var out bytes.Buffer
		if err := gitOperator(f.home, f.workspace, args, &out); err != nil || !strings.Contains(out.String(), "agent/*") {
			t.Fatal(args, out.String(), err)
		}
	}
	for _, args := range [][]string{{"save", "site", "--branch", "main"}, {"save", "next"}, {"save", "next", "--branch", "*"}, {"save", "next", "--branch", "a", "--branch", "a"}, {"save", "next", "--branch", "a", "--remote", "none"}} {
		if err := gitOperator(f.home, f.workspace, args, io.Discard); err == nil {
			t.Error("accepted", args)
		}
	}
	f.git(f.workspace, "remote", "set-url", "--push", "origin", "https://example.org/fork")
	if err := gitOperator(f.home, f.workspace, []string{"save", "next", "--branch", "a"}, io.Discard); err == nil {
		t.Error("accepted a separate push URL")
	}
	worktree := filepath.Join(physicalDir(t), "linked")
	f.git(f.workspace, "worktree", "add", "-q", "--detach", worktree)
	if err := gitOperator(f.home, worktree, []string{"save", "next", "--branch", "a"}, io.Discard); !errors.Is(err, errGitCheckout) {
		t.Error(err)
	}
	if _, err := openGitSession(f.home, worktree, g); err == nil {
		t.Error("opened a grant in another directory")
	}
	if err := gitOperator(f.home, f.workspace, []string{"revoke", "site"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f.s.dir); !os.IsNotExist(err) {
		t.Error("mirror left after revocation")
	}
	if _, err := f.client("fetch"); requestCode(err) != "scope" {
		t.Error("revoked grant still works", err)
	}
	// The same name with other branches must not revive the old session.
	f.git(f.workspace, "config", "--unset", "remote.origin.pushurl")
	if err := gitOperator(f.home, f.workspace, []string{"save", "site", "--branch", "agent/*"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := f.client("push", "origin", "main"); requestCode(err) != "scope" {
		t.Error("changed grant still works", err)
	}
}

func TestGitPushSigned(t *testing.T) {
	f := newGitFixture(t, true)
	f.commit("second")
	old := f.commit("third")
	if err := os.WriteFile("dirty", []byte("unstaged"), 0600); err != nil {
		t.Fatal(err)
	}
	out := f.mustClient("push", "-u", "origin", "main")
	head := f.git(f.workspace, "rev-parse", "HEAD")
	if !strings.Contains(out, "2 signed commits") || head == old || f.tip("main") != head || f.git(f.workspace, "rev-parse", "origin/main") != head {
		t.Fatal(out, old, head, f.tip("main"))
	}
	if got := f.git(f.workspace, "log", "--format=%G? %an %ae %cn %s", "-2"); got != "G Example Dev dev@example.org Example Dev Add third\nG Example Dev dev@example.org Example Dev Add second" {
		t.Fatal(got)
	}
	if got := f.git(f.workspace, "status", "--porcelain"); got != "?? dirty" {
		t.Fatal("changed the working tree", got)
	}
	if f.git(f.workspace, "symbolic-ref", "HEAD") != "refs/heads/main" || f.git(f.workspace, "diff", old, head) != "" {
		t.Fatal("changed the branch or its contents")
	}
	if out = f.mustClient("push"); !strings.Contains(out, "up to date") {
		t.Fatal(out)
	}
	// A new branch without new commits, then a merge on it.
	f.git(f.workspace, "switch", "-q", "-c", "agent/topic")
	f.mustClient("push", "origin", "HEAD")
	if f.tip("agent/topic") != head {
		t.Fatal("branch missing")
	}
	f.commit("fourth")
	f.git(f.workspace, "switch", "-q", "-c", "side", "main")
	f.commit("fifth")
	f.git(f.workspace, "-c", "commit.gpgSign=false", "merge", "-q", "--no-edit", "agent/topic")
	f.mustClient("push", "origin", "side:agent/topic")
	if got := f.git(f.remote, "rev-list", "--count", "--merges", "agent/topic"); got != "1" {
		t.Fatal("lost the merge", got)
	}
	if f.git(f.workspace, "rev-parse", "side") != f.tip("agent/topic") {
		t.Fatal("local source branch not updated")
	}
	if err := f.j.close(false); err != nil {
		t.Fatal(err)
	}
	r := readSessions(t, f.home)
	if len(r.Sessions) != 1 || r.Sessions[0].Writes != 3 || r.Sessions[0].Reads != 1 || r.Unreadable != 0 {
		t.Fatalf("%+v", r)
	}
	if text := r.text(); !strings.Contains(text, "git push main · "+head[:12]+" · 2 new commits") || !strings.Contains(text, "3 writes accepted") || strings.Contains(text, "Add ") {
		t.Fatal(text)
	}
}

func TestGitFetchAndPull(t *testing.T) {
	f := newGitFixture(t, false)
	other := filepath.Join(physicalDir(t), "other")
	f.git(f.home, "clone", "-q", f.remote, other)
	f.git(other, "commit", "-q", "--allow-empty", "-m", "Remote work")
	f.git(other, "push", "-q", "origin", "main", "main:stale", "main:topic")
	if out := f.mustClient("fetch"); !strings.Contains(out, "3 updated") {
		t.Fatal(out)
	}
	if f.git(f.workspace, "rev-parse", "origin/main") != f.tip("main") {
		t.Fatal("tracking branch not updated")
	}
	// A deleted branch makes room for one with the same path prefix.
	f.git(other, "push", "-q", "origin", ":stale", ":topic", "main:topic/next")
	if out := f.mustClient("fetch", "--prune", "origin", "main"); !strings.Contains(out, "1 updated · 2 removed") {
		t.Fatal(out)
	}
	f.mustClient("pull")
	if f.git(f.workspace, "rev-parse", "HEAD") != f.tip("main") {
		t.Fatal("pull did not fast-forward")
	}
	f.git(other, "commit", "-q", "--allow-empty", "-m", "More remote work")
	f.git(other, "push", "-q", "origin", "main")
	want := f.tip("main")
	f.commit("local")
	// The client has not fetched. The host must notice the divergence.
	if _, err := f.client("push"); requestCode(err) != "usage" || f.tip("main") != want {
		t.Fatal("non-fast-forward push", err)
	}
	f.mustClient("pull", "--rebase", "origin", "main")
	if out := f.mustClient("push"); !strings.Contains(out, "Pushed 1 commit to") {
		t.Fatal(out)
	}
	if f.git(f.remote, "rev-parse", "main~1") != want {
		t.Fatal("history replaced")
	}
}

func TestGitBlocked(t *testing.T) {
	f := newGitFixture(t, false)
	f.git(f.workspace, "branch", "private")
	f.git(f.workspace, "tag", "v1")
	before := f.tip("*")
	f.commit("second")
	for _, c := range []struct{ args, code string }{
		{"push --force", "policy"}, {"push -f origin main", "policy"}, {"push --force-with-lease", "policy"}, {"push origin +main", "policy"},
		{"push --delete origin main", "policy"}, {"push origin :main", "policy"}, {"push --tags", "policy"}, {"push --mirror", "policy"}, {"push --all", "policy"},
		{"push origin v1", "usage"}, {"push origin main private", "usage"}, {"push origin private", "scope"}, {"push origin main:refs/tags/v2", "scope"},
		{"push upstream main", "scope"}, {"push https://example.org/x main", "scope"}, {"-c x.y=z push", "usage"}, {"fetch --upload-pack=x", "usage"}, {"fetch origin main:other", "usage"}, {"fetch origin missing", "usage"}, {"pull --no-ff", "usage"},
	} {
		if _, err := f.client(strings.Fields(c.args)...); err == nil || requestCode(err) != c.code {
			t.Errorf("%s: %v", c.args, err)
		}
	}
	f.git(f.workspace, "commit", "-q", "--allow-empty", "--author=Other <other@example.org>", "-m", "Impersonate")
	if _, err := f.client("push"); requestCode(err) != "scope" {
		t.Error("accepted another author", err)
	}
	f.git(f.workspace, "reset", "-q", "--hard", "HEAD~1")
	f.git(f.workspace, "commit", "-q", "--amend", "--allow-empty", "-m", "Amended")
	f.git(f.workspace, "reset", "-q", "--soft", "HEAD~1")
	f.git(f.workspace, "commit", "-q", "--amend", "-m", "Rewrite published history")
	if _, err := f.client("push"); requestCode(err) != "usage" {
		t.Error("accepted rewritten history", err)
	}
	if f.tip("*") != before {
		t.Fatal("a blocked push changed the remote")
	}
	// Another checkout must not publish through this session.
	other := physicalDir(t)
	f.git(other, "init", "-q")
	f.git(other, "commit", "-q", "--allow-empty", "-m", "Unrelated")
	if _, err := f.client("-C", other, "push", "origin", "HEAD:agent/x"); requestCode(err) != "scope" {
		t.Error("pushed another repository", err)
	}
}

func TestGitHostileBundles(t *testing.T) {
	f := newGitFixture(t, false)
	before := f.tip("*")
	hash := f.commit("second")
	common := filepath.Join(f.workspace, ".git")
	bundle := filepath.Join(f.session, "bundle-1")
	send := func(commit string) error {
		_, err := f.handle([]string{"git", "push", "origin", common, "agent/x", commit, "HEAD", "bundle-1"}, f.j)
		return err
	}
	create := func(path string) {
		t.Helper()
		os.Remove(path)
		f.git(f.workspace, "bundle", "create", "-q", path, "HEAD", "--not", "origin/main")
	}
	if err := send(hash); err == nil {
		t.Error("missing bundle")
	}
	if err := os.WriteFile(bundle, []byte("# v2 git bundle\nnot a bundle"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := send(hash); err == nil {
		t.Error("malformed bundle")
	}
	real := filepath.Join(physicalDir(t), "real")
	create(real)
	os.Remove(bundle)
	if err := os.Symlink(real, bundle); err != nil {
		t.Fatal(err)
	}
	if err := send(hash); err == nil {
		t.Error("followed a symlink")
	}
	os.Remove(bundle)
	if err := exec.Command("/usr/bin/mkfifo", bundle).Run(); err != nil {
		t.Fatal(err)
	}
	if err := send(hash); err == nil {
		t.Error("read a pipe")
	}
	create(bundle)
	if err := send(before[:40]); err == nil {
		t.Error("commit differs from the bundle")
	}
	limit := maxPushBundle
	maxPushBundle = 10
	err := send(hash)
	maxPushBundle = limit
	if requestCode(err) != "policy" {
		t.Error("oversized bundle", err)
	}
	// More history than one push may add.
	f.git(f.workspace, "switch", "-q", "-c", "long")
	stream := "commit refs/heads/long\ncommitter Example Dev <dev@example.org> 1700000000 +0000\ndata 0\nfrom refs/heads/long^0\n"
	for range maxGitCommits + 1 {
		stream += "commit refs/heads/long\ncommitter Example Dev <dev@example.org> 1700000000 +0000\ndata 0\n"
	}
	importer := exec.Command("git", "fast-import", "--quiet")
	importer.Dir, importer.Stdin = f.workspace, strings.NewReader(stream)
	if out, err := importer.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	create(bundle)
	if err := send(f.git(f.workspace, "rev-parse", "HEAD")); requestCode(err) != "policy" {
		t.Error("too many commits", err)
	}
	os.Remove(bundle)
	if _, err := f.client("push", "origin", "long:agent/x"); requestCode(err) != "policy" {
		t.Error("too many commits", err)
	}
	f.git(f.workspace, "switch", "-q", "main")
	// A tree entry named .git could plant config in other checkouts.
	blob := f.git(f.workspace, "rev-parse", "HEAD:first")
	tree := f.git(f.workspace, "rev-parse", "HEAD^{tree}")
	raw := new(bytes.Buffer)
	fmt.Fprintf(raw, "40000 .git\x00")
	for i := 0; i < len(tree); i += 2 {
		var b byte
		fmt.Sscanf(tree[i:i+2], "%02x", &b)
		raw.WriteByte(b)
	}
	cmd := exec.Command("git", "hash-object", "-t", "tree", "--literally", "-w", "--stdin")
	cmd.Dir, cmd.Stdin = f.workspace, raw
	out, err := cmd.Output()
	if err != nil || blob == "" {
		t.Fatal(err)
	}
	evil := f.git(f.workspace, "commit-tree", "-p", "HEAD", "-m", "Evil", strings.TrimSpace(string(out)))
	f.git(f.workspace, "update-ref", "refs/heads/main", evil)
	create(bundle)
	if err := send(evil); err == nil {
		t.Error("imported a .git tree entry")
	}
	if f.tip("*") != before {
		t.Fatal("a hostile bundle changed the remote")
	}
	left, _ := filepath.Glob(filepath.Join(f.s.dir, "permit-*"))
	if refs := f.git(f.s.dir, "for-each-ref", "refs/permit"); len(left) != 0 || refs != "" {
		t.Error("left temporary data in the mirror", left, refs)
	}
}

// Git config and hooks in the checkout may run in the sandbox, never on the
// host. Only the host environment lacks the marker variable.
func TestGitHostIgnoresCheckoutPrograms(t *testing.T) {
	f := newGitFixture(t, true)
	marker := filepath.Join(f.home, "marker")
	script := filepath.Join(f.home, "script")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntest -n \"$SANDBOX_FIXTURE\" || echo \"$0\" >> '"+marker+"'\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SANDBOX_FIXTURE", "1")
	for _, hook := range []string{"pre-commit", "post-commit", "commit-msg", "pre-push", "reference-transaction", "post-checkout", "post-update", "pre-receive"} {
		if err := os.MkdirAll(filepath.Join(".git", "hooks"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(script, filepath.Join(".git", "hooks", hook)); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range []string{"core.sshCommand", "core.fsmonitor", "gpg.program", "gpg.ssh.program", "credential.helper", "uploadpack.packObjectsHook", "core.pager", "core.editor"} {
		f.git(f.workspace, "config", key, script)
	}
	f.git(f.workspace, "config", "remote.origin.pushurl", "ext::"+script)
	f.commit("second")
	f.mustClient("push")
	f.mustClient("fetch")
	if f.git(f.workspace, "rev-parse", "HEAD") != f.tip("main") {
		t.Fatal("push missing")
	}
	if data, err := os.ReadFile(marker); !os.IsNotExist(err) {
		t.Fatal("ran on the host", string(data))
	}
}

func TestGitOutcomes(t *testing.T) {
	f := newGitFixture(t, true)
	before, old := f.tip("main"), f.commit("second")
	unchanged := func(name string) {
		t.Helper()
		if f.tip("main") != before || f.git(f.workspace, "rev-parse", "HEAD") != old {
			t.Fatal(name, "changed a branch")
		}
	}
	key := filepath.Join(f.home, "key")
	if err := os.Rename(key, key+".away"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.client("push"); err == nil || err.Error() != errGitSigning.Error() {
		t.Fatal(err)
	}
	unchanged("signing failure")
	if err := os.Rename(key+".away", key); err != nil {
		t.Fatal(err)
	}
	hook := filepath.Join(f.remote, "hooks", "pre-receive")
	if err := os.MkdirAll(filepath.Dir(hook), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hook, []byte("#!/bin/sh\necho private detail >&2\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := f.client("push"); err == nil || err.Error() != errGitRejected.Error() {
		t.Fatal(err)
	}
	unchanged("rejection")
	if err := os.Remove(hook); err != nil {
		t.Fatal(err)
	}
	// Stand in for a connection that fails before or after the update.
	real := f.s.exe
	wrap := func(name, action string) {
		t.Helper()
		f.s.exe = filepath.Join(f.home, name)
		body := "#!/bin/sh\nfor a; do if [ \"$a\" = push ]; then echo push >> '" + f.home + "/attempts'; " + action + " exit 128; fi; done\nexec '" + real + "' \"$@\"\n"
		if err := os.WriteFile(f.s.exe, []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	wrap("before", "")
	if _, err := f.client("push"); err == nil || err.Error() != errGitUnconfirmed.Error() {
		t.Fatal(err)
	}
	unchanged("lost connection")
	wrap("after", "'"+real+"' \"$@\" >/dev/null 2>&1;")
	f.mustClient("push")
	if head := f.git(f.workspace, "rev-parse", "HEAD"); head == old || head != f.tip("main") {
		t.Fatal("readback did not confirm the push")
	}
	if data, err := os.ReadFile(filepath.Join(f.home, "attempts")); err != nil || string(data) != "push\npush\n" {
		t.Fatal("retried a push", string(data), err)
	}
	if err := f.j.close(false); err != nil {
		t.Fatal(err)
	}
	s := readSessions(t, f.home).Sessions
	if len(s) != 1 || s[0].Writes != 1 || s[0].Failed != 2 || !slices.ContainsFunc(s[0].Actions, func(a actionCount) bool { return a.Action == "git push main" && a.Result == "unconfirmed" }) {
		t.Fatalf("%+v", s)
	}
}

// Commits made while a push is in flight must survive.
func TestGitLocalBranchMoves(t *testing.T) {
	f := newGitFixture(t, true)
	f.commit("second")
	inner := f.handle
	var moved string
	f.handle = func(args []string, j *journal) ([]byte, error) {
		data, err := inner(args, j)
		moved = f.git(f.workspace, "commit-tree", "-p", "HEAD", "-m", "Concurrent", "HEAD^{tree}")
		f.git(f.workspace, "update-ref", "refs/heads/main", moved)
		return data, err
	}
	if _, err := f.client("push"); err == nil || !strings.Contains(err.Error(), "succeeded") {
		t.Fatal(err)
	}
	if f.git(f.workspace, "rev-parse", "main") != moved || f.git(f.workspace, "rev-parse", "origin/main") != f.tip("main") {
		t.Fatal("lost a concurrent commit")
	}
}

func TestGitSessionEnvironment(t *testing.T) {
	f := newGitFixture(t, false)
	t.Setenv("TMPDIR", physicalDir(t))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	sock := filepath.Join(f.home, "agent.sock")
	for name, value := range map[string]string{"SSH_AUTH_SOCK": sock, "GH_TOKEN": "synthetic", "GITHUB_TOKEN": "synthetic", "GIT_SSH_COMMAND": "synthetic", "GITLAB_TOKEN": "synthetic"} {
		t.Setenv(name, value)
	}
	s, err := openGitSession(f.home, f.workspace, f.s.grant)
	if err != nil {
		t.Fatal(err)
	}
	for _, agent := range []string{"codex", "sh"} {
		cmd, err := buildSession(agent, nil, f.session, f.home, f.workspace, sessionOptions{git: s})
		if err != nil {
			t.Fatal(err)
		}
		env, args := strings.Join(cmd.Env, "\n"), strings.Join(cmd.Args, "\n")
		if strings.Contains(env, "synthetic") || strings.Contains(env, "SSH_AUTH_SOCK") || !strings.Contains(env, "PERMIT_MODE=git") || !strings.Contains(env, "PERMIT_GIT_REMOTE=origin") {
			t.Error(agent, env)
		}
		for _, path := range append(gitControls(f.workspace), sock, filepath.Join(f.home, ".ssh"), filepath.Join(f.home, ".config", "gh")) {
			if !strings.Contains(args, path) {
				t.Error(agent, "unprotected", path)
			}
		}
	}
	// Other sessions keep the stricter Codex default for .git.
	cmd, err := buildSession("codex", nil, f.session, f.home, f.workspace, sessionOptions{})
	if err != nil || strings.Contains(strings.Join(cmd.Args, "\n"), filepath.Join(f.workspace, ".git")) {
		t.Fatal(err, cmd.Args)
	}
}
