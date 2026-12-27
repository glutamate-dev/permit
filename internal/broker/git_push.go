package broker

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/glutamate-dev/permit/internal/git"
	"github.com/glutamate-dev/permit/internal/policy"
)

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
			if !git.Hash.MatchString(value) {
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
	return c, git.Hash.MatchString(c.tree) && c.author != ""
}

// Create a new commit from checked fields. Signatures, committer and unknown
// headers from the agent's commit are dropped.
func (m gitMirror) recreate(ctx context.Context, c gitCommit, moved map[string]string) (string, error) {
	g := m.Grant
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
	if err != nil || !git.Hash.MatchString(hash) {
		if g.Sign {
			return "", errGitSigning
		}
		return "", errGitMirror
	}
	return hash, nil
}

func (s *GitSession) push(ctx context.Context, r git.Request) (*git.PushReply, error) {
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
	if r.Bundle != "" {
		ref := fmt.Sprintf("refs/permit/in-%d", rand.Uint64())
		defer s.git(context.WithoutCancel(ctx), "", "update-ref", "-d", ref)
		if err = s.receive(ctx, r, ref); err != nil {
			return nil, err
		}
	}
	if kind, err := s.git(ctx, "", "cat-file", "-t", r.Commit); err != nil || kind != "commit" {
		return nil, policy.UsageError("The remote no longer has this history. Run git fetch, then push again")
	}
	tip := heads[r.Branch]
	if tip != "" {
		if _, err = s.git(ctx, "", "merge-base", "--is-ancestor", tip, r.Commit); err != nil {
			return nil, policy.UsageError("The remote branch has other commits. Run git pull --rebase, then push again. Force pushes are blocked")
		}
	}
	reply := &git.PushReply{Branch: r.Branch, Old: r.Commit, New: r.Commit}
	if tip == r.Commit {
		return reply, nil
	}
	list, err := s.git(ctx, "", "rev-list", "--topo-order", "--reverse", fmt.Sprintf("--max-count=%d", git.MaxCommits+1), r.Commit, "--not", "--branches")
	if err != nil {
		return nil, errGitMirror
	}
	added := strings.Fields(list)
	if len(added) > git.MaxCommits {
		return nil, policy.Denied("Push has more than 100 new commits. Run git fetch, or ask the operator to push it")
	}
	// The agent can build trees without writing the working copy. Check
	// every new commit against each parent, even if a later commit reverts
	// the edit. Also check the destination against its old tip in case
	// the proposed commits already exist on a different remote branch.
	var revisions strings.Builder
	for _, hash := range added {
		revisions.WriteString(hash + "\n")
	}
	if tip != "" {
		revisions.WriteString(r.Commit + " " + tip + "\n")
	}
	if revisions.Len() > 0 {
		changed, err := s.git(ctx, revisions.String(), "diff-tree", "--stdin", "--root", "-m", "-r",
			"--no-renames", "--no-commit-id", "--name-only", "--", ":(icase,glob)**/.permit.json")
		if err != nil {
			return nil, errGitMirror
		}
		if changed != "" {
			return nil, policy.ScopeError("Project rules are read-only. Ask the operator to publish .permit.json changes outside Permit")
		}
	}
	// Check the whole range before asking for the first signature.
	commits := make([]gitCommit, len(added))
	for i, hash := range added {
		raw, err := gitCall{dir: s.dir, env: []string{"GIT_DIR=" + s.dir}, transport: "none"}.run(ctx, s.home, s.exe, "cat-file", "commit", hash)
		c, ok := parseCommit(raw)
		if err != nil || !ok {
			return nil, policy.UsageError("Use UTF-8 commit messages up to 64 KiB, then push again")
		}
		if c.author != s.Grant.Author || c.email != s.Grant.Email {
			return nil, policy.ScopeError("New commits must use the author in git scope")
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
		reply.New = moved[r.Commit]
		reply.Commits, reply.Signed = len(added), s.Grant.Sign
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
	// Signing can wait for the operator. Honor a revocation or switch in the meantime.
	if !s.current() {
		err = policy.ScopeError("Git push was switched off or its grant changed. Nothing was pushed")
	} else if ctx.Err() != nil {
		err = errGitSigning
	} else {
		err = s.publish(ctx, r.Branch, reply.New)
	}
	if err != nil {
		if reply.Bundle != "" {
			s.exchange.Remove(reply.Bundle)
		}
		return nil, err
	}
	reply.Changed = true
	// The next sync repairs this ref if the update fails.
	s.git(context.WithoutCancel(ctx), "", "update-ref", "refs/heads/"+r.Branch, reply.New)
	return reply, nil
}

// One attempt, never forced. Git compares against the branch that the remote
// advertises at that moment, so a concurrent push is rejected as well.
func (m gitMirror) publish(ctx context.Context, branch, hash string) error {
	ref := "refs/heads/" + branch
	out, err := m.remote(ctx, "push", "--porcelain", "--no-verify", "--no-follow-tags", "--no-signed", "--recurse-submodules=no", m.Grant.URL, hash+":"+ref)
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
	out, err = m.remote(check, "ls-remote", m.Grant.URL, ref)
	if err == nil && slices.Contains(strings.Split(strings.TrimSpace(string(out)), "\n"), hash+"\t"+ref) {
		return nil
	}
	return git.ErrGitUnconfirmed
}
