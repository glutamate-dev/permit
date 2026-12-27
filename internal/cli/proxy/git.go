package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/glutamate-dev/permit/internal/git"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
)

// The sandbox has no signing key or push login. Its .git/config is read-only.
var gitLocalConfig = []string{"-c", "commit.gpgSign=false", "-c", "tag.gpgSign=false", "-c", "credential.helper=", "-c", "branch.autoSetupMerge=false"}

var errGitLocal = errors.New("Local git command failed. Check git status")

func gitVerb(args []string) int {
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case slices.Contains([]string{"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--attr-source"}, a):
			i++
		case !strings.HasPrefix(a, "-"):
			return i
		}
	}
	return len(args)
}

func GitClient(dir string, args []string, w io.Writer) error {
	i := gitVerb(args)
	verb := ""
	var rest []string
	if i < len(args) {
		verb, rest = args[i], args[i+1:]
	}
	help := slices.ContainsFunc(rest, func(a string) bool { return a == "--help" || a == "-h" })
	brokered := slices.Contains([]string{"push", "fetch", "pull"}, verb)
	switch {
	case len(args) == 0 || len(args) == 1 && (args[0] == "help" || args[0] == "--help" || args[0] == "-h") || brokered && help:
		_, err := fmt.Fprintln(w, git.ClientHelp)
		return err
	case verb == "scope" && len(rest) == 0:
		return SendRequest(dir, []string{"git", "scope"}, Presentation{}, w)
	case !brokered:
		exe, err := session.GitProgram()
		if err != nil {
			return err
		}
		return syscall.Exec(exe, slices.Concat([]string{"git"}, gitLocalConfig, args), os.Environ())
	}
	for global := args[:i]; len(global) > 0; global = global[1:] {
		switch global[0] {
		case "--no-pager", "-P", "--no-optional-locks":
		case "-C":
			if len(global) < 2 || os.Chdir(global[1]) != nil {
				return policy.UsageError("Check the directory after -C")
			}
			global = global[1:]
		default:
			return policy.UsageError("Use git " + verb + " without config or directory overrides")
		}
	}
	c, err := openGitCheckout(dir)
	if err != nil {
		return err
	}
	switch verb {
	case "push":
		return c.push(rest, w)
	case "fetch":
		return c.fetch(rest, w)
	}
	return c.pull(rest, w)
}

type gitCheckout struct{ exe, session, common, remote string }

func openGitCheckout(dir string) (gitCheckout, error) {
	c := gitCheckout{session: dir, remote: "origin"}
	if !filepath.IsAbs(dir) {
		return c, ipc.ErrUnavailable
	}
	rules, err := SessionRules(dir)
	if err != nil {
		return c, err
	}
	if remote := rules.ScopeOf("git").Remote; git.RemoteName.MatchString(remote) {
		c.remote = remote
	}
	if c.exe, err = session.GitProgram(); err != nil {
		return c, err
	}
	if c.common, err = c.git("", "rev-parse", "--path-format=absolute", "--git-common-dir"); err != nil {
		return c, policy.UsageError("Run this inside the session's checkout")
	}
	return c, nil
}

func (c gitCheckout) git(in string, args ...string) (string, error) {
	cmd := exec.Command(c.exe, append(slices.Clone(gitLocalConfig), args...)...)
	cmd.Stdin = strings.NewReader(in)
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

func (c gitCheckout) request(reply any, args ...string) error {
	var out bytes.Buffer
	if err := SendRequest(c.session, append([]string{"git"}, args...), Presentation{}, &out); err != nil {
		return err
	}
	if json.Unmarshal(out.Bytes(), reply) != nil {
		return ipc.ErrUnavailable
	}
	return nil
}

func (c gitCheckout) unbundle(name string) error {
	if name == "" {
		return nil
	}
	if !git.BundleName.MatchString(name) {
		return ipc.ErrUnavailable
	}
	path := filepath.Join(c.session, name)
	defer os.Remove(path)
	if _, err := c.git("", "bundle", "unbundle", path); err != nil {
		return errGitLocal
	}
	return nil
}

func (c gitCheckout) tracking() (map[string]string, error) {
	prefix := "refs/remotes/" + c.remote + "/"
	out, err := c.git("", "for-each-ref", "--format=%(objectname) %(refname) %(symref)", prefix)
	if err != nil {
		return nil, errGitLocal
	}
	refs := map[string]string{}
	for line := range strings.Lines(out) {
		// Leave the symbolic HEAD of the remote alone.
		if f := strings.Fields(line); len(f) == 2 {
			refs[strings.TrimPrefix(f[1], prefix)] = f[0]
		}
	}
	return refs, nil
}

func (c gitCheckout) remoteOnly(args []string, flags ...string) ([]string, error) {
	var words []string
	for _, a := range args {
		switch {
		case !strings.HasPrefix(a, "-"):
			words = append(words, a)
		case !slices.Contains(flags, a):
			return nil, policy.UsageError("Option unavailable for brokered git. Run git help")
		}
	}
	return words, nil
}

func (c gitCheckout) fetch(args []string, w io.Writer) error {
	words, err := c.remoteOnly(args, "-p", "--prune", "-q", "--quiet", "-v", "--verbose", "--no-tags")
	if err != nil {
		return err
	}
	remote := c.remote
	if len(words) > 0 {
		remote, words = words[0], words[1:]
	}
	if slices.ContainsFunc(words, func(s string) bool { return !git.ValidBranch(s) }) {
		return policy.UsageError("Name branches without refspecs. Run git help")
	}
	old, err := c.tracking()
	if err != nil {
		return err
	}
	// Requests are bounded. Missing hints only make the reply larger.
	have := []string{}
	for _, hash := range old {
		if len(have) < 60 && !slices.Contains(have, hash) {
			have = append(have, hash)
		}
	}
	var reply git.FetchReply
	if err = c.request(&reply, append([]string{"fetch", remote, c.common}, have...)...); err != nil {
		return err
	}
	if err = c.unbundle(reply.Bundle); err != nil {
		return err
	}
	prefix := "refs/remotes/" + c.remote + "/"
	var remove, update strings.Builder
	removed, updated := 0, 0
	for name, hash := range old {
		if reply.Branches[name] == "" {
			fmt.Fprintf(&remove, "delete %s%s %s\n", prefix, name, hash)
			removed++
		}
	}
	for name, hash := range reply.Branches {
		if old[name] != hash {
			previous := old[name]
			if previous == "" {
				previous = strings.Repeat("0", len(hash))
			}
			fmt.Fprintf(&update, "update %s%s %s %s\n", prefix, name, hash, previous)
			updated++
		}
	}
	// Remove first. A deleted branch can share a path with a new one.
	for _, refs := range []string{remove.String(), update.String()} {
		if refs != "" {
			if _, err = c.git(refs, "update-ref", "-m", "permit: fetch", "--stdin"); err != nil {
				return errors.New("Could not update the remote branches. Run git fetch again")
			}
		}
	}
	if _, err = fmt.Fprintf(w, "Fetched %s · %d updated · %d removed\n", c.remote, updated, removed); err != nil {
		return err
	}
	// Every branch is current now. Still report a name that does not exist.
	for _, name := range words {
		if reply.Branches[name] == "" {
			return policy.UsageError("The remote has no such branch. Run git branch -r")
		}
	}
	return nil
}

func (c gitCheckout) pull(args []string, w io.Writer) error {
	words, err := c.remoteOnly(args, "--ff-only", "--rebase", "-r", "-q", "--quiet", "--no-tags")
	if err != nil {
		return err
	}
	rebase := slices.Contains(args, "--rebase") || slices.Contains(args, "-r")
	if len(words) > 2 || rebase && slices.Contains(args, "--ff-only") {
		return policy.UsageError("Run git help")
	}
	branch, _ := c.git("", "symbolic-ref", "--quiet", "--short", "HEAD")
	if len(words) == 2 {
		branch = words[1]
	}
	if !git.ValidBranch(branch) {
		return policy.UsageError("Name one branch, such as git pull " + c.remote + " main")
	}
	if err = c.fetch(words[:min(len(words), 1)], w); err != nil {
		return err
	}
	ref := "refs/remotes/" + c.remote + "/" + branch
	if _, err = c.git("", "rev-parse", "--verify", "--quiet", ref); err != nil {
		return policy.UsageError("The remote has no such branch. Run git branch -r")
	}
	command := []string{"merge", "--ff-only", ref}
	if rebase {
		command = []string{"rebase", ref}
	}
	cmd := exec.Command(c.exe, append(slices.Clone(gitLocalConfig), command...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, w, os.Stderr
	return cmd.Run()
}

func (c gitCheckout) push(args []string, w io.Writer) error {
	var words []string
	for _, a := range args {
		switch {
		case slices.Contains([]string{"-u", "--set-upstream", "-q", "--quiet", "-v", "--verbose", "--progress", "--no-progress"}, a):
		case strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+"):
			return policy.Denied("Only plain fast-forward pushes of one branch are available. Run git help")
		default:
			words = append(words, a)
		}
	}
	if len(words) > 2 {
		return policy.UsageError("Push one branch at a time. Run git help")
	}
	remote, spec := c.remote, "HEAD"
	if len(words) > 0 {
		remote = words[0]
	}
	if len(words) > 1 {
		spec = words[1]
	}
	source, target, mapped := strings.Cut(spec, ":")
	if source == "" || mapped && target == "" {
		return policy.Denied("Deleting remote branches is blocked")
	}
	current, _ := c.git("", "symbolic-ref", "--quiet", "HEAD")
	ref := "HEAD"
	if source != "HEAD" {
		ref = "refs/heads/" + strings.TrimPrefix(source, "refs/heads/")
	}
	if !mapped {
		target = ref
		if ref == "HEAD" {
			target = current
		}
	}
	target = strings.TrimPrefix(target, "refs/heads/")
	if target == "" {
		return policy.UsageError("HEAD is detached. Use git push " + c.remote + " HEAD:BRANCH")
	}
	hash, err := c.git("", "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err != nil {
		return policy.UsageError("Push HEAD or an existing local branch. Tags are unavailable")
	}
	request := []string{"push", remote, c.common, target, hash}
	known := "--remotes=" + c.remote
	count, err := c.git("", "rev-list", "--count", ref, "--not", known)
	if err != nil {
		return errGitLocal
	}
	if n, err := strconv.Atoi(count); err != nil || n > git.MaxCommits {
		return policy.Denied("Push has more than 100 new commits. Run git fetch, or ask the operator to push it")
	} else if n > 0 {
		name := fmt.Sprintf("bundle-%d", rand.Uint64())
		path := filepath.Join(c.session, name)
		defer os.Remove(path)
		if _, err = c.git("", "bundle", "create", "--quiet", path, ref, "--not", known); err != nil {
			return errGitLocal
		}
		request = append(request, ref, name)
	}
	var reply git.PushReply
	if err = c.request(&reply, request...); err != nil {
		return err
	}
	if !reply.Changed {
		_, err = fmt.Fprintf(w, "%s/%s is up to date\n", c.remote, target)
		return err
	}
	kind := "commits"
	if reply.Commits == 1 {
		kind = "commit"
	}
	if reply.Signed {
		kind = "signed " + kind
	}
	fmt.Fprintf(w, "Pushed %d %s to %s/%s · %s\n", reply.Commits, kind, c.remote, target, reply.New)
	// The push is done. From here on, only the local view can be out of date.
	if err = c.unbundle(reply.Bundle); err != nil {
		return errors.New("The push succeeded, but its commits could not be saved here. Run git pull --rebase")
	}
	if _, err = c.git("", "update-ref", "-m", "permit: push", "refs/remotes/"+c.remote+"/"+target, reply.New); err != nil {
		return errors.New("The push succeeded, but this checkout is out of date. Run git pull --rebase")
	}
	if reply.New == reply.Old {
		return nil
	}
	// Same files, new hashes. Compare with the old value so that commits made
	// in the meantime are never dropped.
	if ref == "HEAD" && current != "" {
		ref = current
	}
	if _, err = c.git("", "update-ref", "--no-deref", "-m", "permit: push", ref, reply.New, reply.Old); err != nil {
		return fmt.Errorf("The push succeeded, but your local branch moved. Rebase it onto %s/%s", c.remote, target)
	}
	return nil
}
