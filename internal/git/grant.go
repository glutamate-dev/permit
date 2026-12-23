package git

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/glutamate-dev/permit/internal/policy"
)

const Usage = `Host commands · use the checkout root for save and run
  permit git save NAME --branch PATTERN [--branch PATTERN ...] [--remote origin]
  permit git list
  permit git show NAME
  permit git run NAME codex|claude|sh [agent options] [task]
  permit git revoke NAME
A pattern is one branch or a prefix such as 'agent/*'. The grant approves every
fast-forward push to those branches without another prompt. The host recreates
new commits with your identity and signs them if commit.gpgSign is enabled.`

const ClientHelp = `Session commands
git scope
git fetch [REMOTE [BRANCH ...]]
git pull [--ff-only|--rebase] [REMOTE [BRANCH]]
git push [-u] [REMOTE [BRANCH | HEAD | SOURCE:BRANCH]]
Other git commands run locally in the sandbox. Use git help COMMAND for those.
Commit normally without signing. On push the host recreates up to 100 new
commits, signs them if the grant says so and updates your local branch. Commit
hashes change. Force, delete, tag and bulk pushes are blocked.`

var Transports = []string{"https", "ssh"}

var RemoteName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

var gitBranchName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]*(/[a-zA-Z0-9_][a-zA-Z0-9._-]*)*$`)

var Hash = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

var gitSCP = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*:[a-zA-Z0-9_~/][a-zA-Z0-9_~./+-]*$`)

var ErrGitCheckout = errors.New("Use the root of a standard Git checkout. Linked worktrees and submodules are unsupported")

// Everything that authorizes a push lives here. The checkout's own config is
// writable by an agent, so it is read once at save time for human review.
type Grant struct {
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

func ValidBranch(s string) bool {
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

func ValidGitURL(s string) bool {
	if len(s) > 1024 || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return false
	}
	if filepath.IsAbs(s) {
		// Only tests enable local remotes.
		return slices.Contains(Transports, "file")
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

func (g Grant) Valid() bool {
	if !policy.GrantName.MatchString(g.Name) || g.Created.IsZero() || !filepath.IsAbs(g.Workspace) || filepath.Clean(g.Workspace) != g.Workspace ||
		!RemoteName.MatchString(g.Remote) || !ValidGitURL(g.URL) || len(g.Branches) == 0 || len(g.Branches) > 8 ||
		g.Author == "" || g.Email == "" || !printable(g.Author, 200) || !printable(g.Email, 200) || strings.ContainsAny(g.Author+g.Email, "<>") ||
		!printable(g.SigningKey, 1024) || !slices.Contains([]string{"", "openpgp", "ssh", "x509"}, g.SigningFormat) {
		return false
	}
	for _, pattern := range g.Branches {
		if !ValidBranch(strings.TrimSuffix(pattern, "/*")) {
			return false
		}
	}
	return true
}

func (g Grant) Allows(branch string) bool {
	if !ValidBranch(branch) {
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

func (g Grant) Summary() string {
	signed := "unsigned"
	if g.Sign {
		signed = "signed"
	}
	return fmt.Sprintf("%s · %s · %s · %s", g.Remote, g.URL, strings.Join(g.Branches, " "), signed)
}

// Requests carry the client's shared Git directory only for comparison. The
// host never opens it.
type Request struct {
	Verb, Branch, Commit, Ref, Bundle string
	Have                              []string
}

func (g Grant) Parse(args []string) (Request, error) {
	var r Request
	if len(args) < 2 || args[0] != "git" {
		return r, policy.Denied("This session only brokers git fetch and push. Run git help")
	}
	r.Verb = args[1]
	if slices.Equal(args, []string{"git", "scope"}) {
		return r, nil
	}
	if r.Verb != "fetch" && r.Verb != "push" {
		return r, policy.Denied("Only git fetch and push reach the host. Run git help")
	}
	if len(args) < 4 {
		return r, policy.UsageError("Run git help")
	}
	if args[2] != g.Remote {
		return r, policy.ScopeError("Remote outside this grant. Run git scope")
	}
	if !strings.EqualFold(args[3], filepath.Join(g.Workspace, ".git")) {
		return r, policy.ScopeError("Repository outside this grant. Run git scope")
	}
	rest := args[4:]
	if r.Verb == "fetch" {
		for _, hash := range rest {
			if !Hash.MatchString(hash) {
				return r, policy.UsageError("Run git help")
			}
		}
		r.Have = rest
		return r, nil
	}
	if len(rest) != 2 && len(rest) != 4 || !Hash.MatchString(rest[1]) {
		return r, policy.UsageError("Run git help")
	}
	r.Branch, r.Commit = rest[0], rest[1]
	if !g.Allows(r.Branch) {
		return r, policy.ScopeError("Branch outside this grant. Run git scope")
	}
	if len(rest) == 4 {
		r.Ref, r.Bundle = rest[2], rest[3]
		local, branch := strings.CutPrefix(r.Ref, "refs/heads/")
		if r.Ref != "HEAD" && (!branch || !ValidBranch(local)) || !BundleName.MatchString(r.Bundle) {
			return r, policy.UsageError("Use simple branch names. Run git help")
		}
	}
	return r, nil
}
