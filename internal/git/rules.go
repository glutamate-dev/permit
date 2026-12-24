package git

import (
	"fmt"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/policy"
)

func (g Grant) Rules(source string) policy.Snapshot {
	scope := policy.Scope{Source: source, Grant: g.Name, Remote: g.Remote}
	limits := []string{"one fast-forward branch", fmt.Sprintf("up to %d new commits", MaxCommits), "new commits and existing branch updates must preserve .permit.json"}
	if g.Sign {
		limits = append(limits, "host signing required")
	}
	branch := "main"
	if len(g.Branches) > 0 {
		branch = strings.TrimSuffix(g.Branches[0], "*")
		if strings.HasSuffix(branch, "/") {
			branch += "example"
		}
	}
	return policy.Effective(scope,
		policy.Rule{
			Ref: policy.Builtin("git.scope", 1), Action: "git scope",
			Capability: "git.scope", Effect: policy.Allow,
			Fields:  []string{"remote", "workspace", "url", "branches", "author", "signed", "maxCommits"},
			Example: "git scope", Blocked: "git scope other",
		},
		policy.Rule{
			Ref: policy.Builtin("git.fetch", 1), Action: "git fetch",
			Capability: "git.read", Effect: policy.Allow,
			Limits: []string{"saved remote and checkout only"},
			Fields: []string{"branches", "bundle"}, Names: []string{"branches"},
			Example: "git fetch", Blocked: "git fetch --all",
		},
		policy.Rule{
			Ref: policy.Builtin("git.push", 2), Action: "git push",
			Capability: "git.push", Effect: policy.Allow,
			Limits: limits, Requires: slices.Clone(g.Branches),
			Fields:  []string{"branch", "old", "new", "commits", "signed", "changed", "bundle"},
			Names:   []string{"branch"},
			Example: "git push " + g.Remote + " " + branch, Blocked: "git push --force or a commit changing .permit.json",
		},
	)
}

func (g Grant) decide(verb, source string, err error) policy.Decision {
	reason := "Read within the approved repository and remote"
	if verb == "push" {
		reason = "Pre-approved branch. A live fast-forward check and host commit checks are still required"
	}
	action := "git " + verb
	if verb != "scope" && verb != "fetch" && verb != "push" {
		verb, action = "unknown", "unknown"
	}
	return g.Rules(source).Resolve("git."+verb, action, reason, err)
}

func (g Grant) Compile(args []string, source string) (Request, policy.Decision) {
	r, err := g.Parse(args)
	d := g.decide(r.Verb, source, err)
	if d.Effect != policy.Allow {
		return Request{}, d
	}
	return r, d
}

// Preview checks a destination without reading a repository or producing a
// bundle. Execution also verifies the real checkout, tip, objects and lease.
func (g Grant) Preview(args []string, source string) policy.Decision {
	if len(args) < 2 || args[0] != "git" {
		return g.decide("", source, policy.UsageError("Expected git scope, fetch or push REMOTE BRANCH"))
	}
	switch args[1] {
	case "scope", "fetch":
		if len(args) == 2 || args[1] == "fetch" && len(args) == 3 && args[2] == g.Remote {
			return g.decide(args[1], source, nil)
		}
	case "push":
		if len(args) == 4 && args[2] == g.Remote {
			if !g.Allows(args[3]) {
				return g.decide("push", source, policy.ScopeError("Branch outside this grant. Run git scope"))
			}
			return g.decide("push", source, nil)
		}
	}
	return g.decide(args[1], source, policy.Denied("Preview git scope, fetch or push REMOTE BRANCH within the grant"))
}
