package broker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/glutamate-dev/permit/internal/git"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
)

func (s *GitSession) fetch(ctx context.Context, have []string) (*git.FetchReply, error) {
	unlock, err := s.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err = s.sync(ctx); err != nil {
		return nil, err
	}
	var reply git.FetchReply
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
		if hash, ok := strings.CutPrefix(strings.TrimSpace(line), "commit "); ok && git.Hash.MatchString(hash) {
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
	return &reply, nil
}

// Build the bundle in private, then hand over a finished copy.
func (s *GitSession) export(ctx context.Context, exclude, revision string) (string, error) {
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
		return "", ipc.ErrUnavailable
	}
	_, err = io.Copy(out, in)
	if out.Close() != nil || err != nil {
		s.exchange.Remove(name)
		return "", ipc.ErrUnavailable
	}
	return name, nil
}

// Take a private, bounded copy before Git parses anything. Then import with
// object checks, which also verifies that prerequisite commits are known.
func (s *GitSession) receive(ctx context.Context, r git.Request, ref string) error {
	in, err := s.exchange.OpenFile(r.Bundle, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ipc.ErrUnavailable
	}
	defer in.Close()
	if st, err := in.Stat(); err != nil || !st.Mode().IsRegular() {
		return ipc.ErrUnavailable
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
		return policy.Denied("Push exceeds 64 MiB. Ask the operator to push it")
	}
	call := gitCall{dir: s.dir, env: []string{"GIT_DIR=" + s.dir}, transport: "file"}
	if _, err = call.run(ctx, s.home, s.exe, "-c", "fetch.fsckObjects=true", "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", path, "+"+r.Ref+":"+ref); err != nil {
		return policy.UsageError("Could not import these commits. Run git fetch, then push again")
	}
	if got, err := s.git(ctx, "", "rev-parse", "--verify", ref); err != nil || got != r.Commit {
		return policy.UsageError("The branch moved while pushing. Push again")
	}
	return nil
}
