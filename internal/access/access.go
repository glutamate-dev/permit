// Package access composes trusted grants and compiles the same request for
// offline preview and live dispatch. It has no provider clients or storage.
package access

import (
	"slices"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/git"
	"github.com/glutamate-dev/permit/internal/kube"
	"github.com/glutamate-dev/permit/internal/policy"
)

// Grants is selected on the host. Providers are independent of each other.
// The client cannot provide or switch these grants.
type Grants struct {
	AWS        *aws.Scope
	Kubernetes *kube.Grant
	MySQL      *database.Grant
	Redshift   *database.Grant
	Git        *git.Grant
	// Proposals need a grant for the same platform. ChangeECS names the one
	// cluster that a plan may target.
	ChangeKube   bool
	ChangeECS    string
	ChangeStatus bool
	// Off lists rule IDs that the operator disabled.
	Off []string
	// Unavailable explains why a provider that is switched on cannot be
	// used. The hints are static host text and may reach the client.
	Unavailable map[string]string
}

// Database returns the slot for one kind of database grant.
func (g Grants) Database(k database.Kind) *database.Grant {
	if k == database.MySQL {
		return g.MySQL
	}
	return g.Redshift
}

// WithDatabase places a grant in the slot for its kind.
func (g Grants) WithDatabase(d *database.Grant) Grants {
	if d.Kind() == database.MySQL {
		g.MySQL = d
	} else {
		g.Redshift = d
	}
	return g
}

func (g Grants) proposals() bool { return g.ChangeKube || g.ChangeECS != "" }

// A partially initialized provider or a proposal without its platform
// invalidates the whole set. It must never fall back to another grant.
func (g Grants) valid() bool {
	if g.AWS != nil && g.AWS.ValidateLocal() != nil || g.Kubernetes != nil && !g.Kubernetes.Valid() || g.Git != nil && !g.Git.Valid() ||
		g.MySQL != nil && (!g.MySQL.Pinned() || g.MySQL.Kind() != database.MySQL) ||
		g.Redshift != nil && (!g.Redshift.Pinned() || g.Redshift.Kind() != database.Redshift) || g.ChangeKube && g.Kubernetes == nil {
		return false
	}
	if g.ChangeECS != "" {
		if g.AWS == nil {
			return false
		}
		if _, err := g.AWS.PinECS(g.ChangeECS); err != nil {
			return false
		}
	}
	return true
}

var labels = map[string]string{"aws": "AWS", "kubectl": "Kubernetes", "mysql": "MySQL", "redshift": "Redshift", "git": "Git", "changes": "Change proposals"}

func (g Grants) outside(args []string, source string) Request {
	condition, err := "policy.scope", policy.Denied("Operation outside this session")
	if len(args) > 0 {
		name, known := labels[args[0]]
		if hint := g.Unavailable[args[0]]; hint != "" {
			condition, err = "grant.changed", policy.ScopeError(hint)
		} else if known {
			err = policy.Denied(name + " access is switched off for this checkout. Only the operator can enable it with permit access")
		}
	}
	d := policy.Decide(policy.Builtin("policy.scope", 1), ActionName(args), condition, "", err)
	d.Scope = &policy.Scope{Source: source}
	return Request{Decision: d}
}

func (g Grants) Rules(source string) policy.Snapshot {
	if !g.valid() {
		return policy.Effective(policy.Scope{Source: source})
	}
	parts := map[string]policy.Snapshot{}
	if g.AWS != nil {
		parts["aws"] = g.AWS.Rules(source)
	}
	if g.Kubernetes != nil {
		parts["kubectl"] = g.Kubernetes.Rules(source)
	}
	for _, d := range []*database.Grant{g.MySQL, g.Redshift} {
		if d != nil {
			parts[string(d.Kind())] = d.Rules(source)
		}
	}
	if g.Git != nil {
		parts["git"] = g.Git.Rules(source)
	}
	var platforms []string
	if g.proposals() {
		target := policy.Scope{Source: source, Cluster: g.ChangeECS}
		if g.ChangeKube {
			platforms = append(platforms, "kube")
			target.Namespace, target.Grant = g.Kubernetes.Namespace, g.Kubernetes.Name
		}
		if g.ChangeECS != "" {
			platforms = append(platforms, "ecs")
		}
		parts["changes"] = policy.Effective(target)
	}
	rules := changes.Rules(platforms...)
	if g.ChangeStatus && len(rules) == 0 {
		rules = append(rules, changes.StatusRule())
	}
	scope := policy.Scope{Source: source}
	var scopes map[string]policy.Scope
	var excluded []string
	for name, part := range parts {
		if len(parts) == 1 {
			scope = part.Scope
		} else {
			if scopes == nil {
				scopes = map[string]policy.Scope{}
			}
			scopes[name] = part.Scope
		}
		rules = append(rules, part.Rules...)
		excluded = append(excluded, part.Excluded...)
	}
	rules = slices.DeleteFunc(rules, func(r policy.Rule) bool {
		if off := slices.Contains(g.Off, r.ID); off {
			excluded = append(excluded, r.ID)
			return true
		}
		return false
	})
	snapshot := policy.Effective(scope, rules...)
	slices.Sort(excluded)
	snapshot.Excluded, snapshot.Scopes = slices.Compact(excluded), scopes
	return snapshot
}

// Request is ephemeral. Only the decision, approved identifiers and
// operation receipts may cross into history. In particular a Query holds
// reconstructed SQL, and a Git request may contain a private path.
type Request struct {
	rule      policy.Rule
	Decision  policy.Decision
	Requested []policy.Resource
	AWS       *aws.Read
	Kube      *kube.Request
	Query     *database.Query
	Database  *database.Grant
	Git       *git.Request
	Proposal  []changes.Spec
	ChangeID  string
}

// Compile takes the provider name as the first word. An AWS service can
// share its name with another provider, so there is no default.
func (g Grants) Compile(args []string, source string) Request {
	s := g.Rules(source)
	return g.compile(args, s, false).bind(s)
}

// Preview differs only for Git, where a live request also carries the
// checkout path and commit.
func (g Grants) Preview(args []string, source string) Request {
	s := g.Rules(source)
	return g.compile(args, s, true).bind(s)
}

// Even a successful provider parse needs an exact match in the effective
// snapshot. This also supplies the public metadata used in an explanation.
func (r Request) bind(s policy.Snapshot) Request {
	r.Decision.PolicyDigest = s.Digest()
	if r.Decision.ErrorValue() != nil {
		return r
	}
	rule, ok := s.Lookup(r.Decision.ID)
	if !ok || rule.Ref != r.Decision.Ref || rule.Action != r.Decision.Action || rule.Effect != r.Decision.Effect {
		hint := "No matching permission in the selected grant"
		if slices.Contains(s.Excluded, r.Decision.ID) {
			hint = "Switched off by the operator. Only they can enable it with permit access"
		}
		d := policy.Decide(policy.Builtin("policy.scope", 1), r.Decision.Action, "policy.scope", "", policy.ScopeError(hint))
		d.Scope, d.PolicyDigest = r.Decision.Scope, r.Decision.PolicyDigest
		if d.Scope == nil {
			d.Scope = &s.Scope
		}
		return Request{Decision: d}
	}
	r.rule = rule
	return r
}

func (g Grants) compile(args []string, s policy.Snapshot, preview bool) Request {
	source := s.Scope.Source
	if !g.valid() || len(args) == 0 {
		return g.outside(args, source)
	}
	var r Request
	switch provider := args[0]; {
	case provider == "aws" && g.AWS != nil:
		op, d := g.AWS.Compile(args[1:], source)
		r.Decision, r.AWS, r.Requested = d, &op, op.Requested
	case provider == "kubectl" && g.Kubernetes != nil:
		op, d := g.Kubernetes.Compile(args, source)
		r.Decision, r.Kube, r.Requested = d, &op, op.Requested()
	case provider == "mysql" && g.MySQL != nil, provider == "redshift" && g.Redshift != nil:
		grant := g.Database(database.Kind(provider))
		query, d := grant.Compile(args, source)
		r.Decision, r.Query, r.Database = d, &query, grant
		if query.Relation != "" {
			r.Requested = []policy.Resource{{Kind: "relation", Name: query.Relation}}
		}
	case provider == "git" && g.Git != nil && preview:
		r.Decision = g.Git.Preview(args, source)
	case provider == "git" && g.Git != nil:
		op, d := g.Git.Compile(args, source)
		r.Decision, r.Git = d, &op
		if op.Verb == "push" {
			r.Requested = []policy.Resource{{Kind: "branch", Name: op.Branch}}
		}
	case provider == "changes" && (g.proposals() || g.ChangeStatus && len(args) > 1 && args[1] == "status"):
		s.Scope = s.ScopeOf("changes")
		r.Proposal, r.Decision = changes.Compile(s, args)
		if r.Decision.Effect == policy.Allow && r.Decision.Action == "changes status" {
			r.ChangeID = args[2]
		}
	default:
		return g.outside(args, source)
	}
	return r
}
