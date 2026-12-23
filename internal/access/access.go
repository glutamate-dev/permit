// Package access composes trusted grants and compiles the same request for
// offline preview and live dispatch. It has no provider clients or storage.
package access

import (
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/git"
	"github.com/glutamate-dev/permit/internal/kube"
	"github.com/glutamate-dev/permit/internal/policy"
)

// Grants is selected on the host. Changes is true only for the explicit
// change launcher. The client cannot provide or switch these grants.
type Grants struct {
	AWS        *aws.Scope
	Kubernetes *kube.Grant
	Database   *database.Grant
	Git        *git.Grant
	Changes    bool
}

// A change session is the one supported combination. Ambiguous authority
// or a partially initialized provider must never fall back to another grant.
func (g Grants) valid() bool {
	switch {
	case g.Database != nil:
		return g.Database.Pinned() && g.Git == nil && g.Kubernetes == nil && g.AWS == nil && !g.Changes
	case g.Git != nil:
		return g.Git.Valid() && g.Kubernetes == nil && g.AWS == nil && !g.Changes
	case g.Kubernetes != nil && !g.Kubernetes.Valid(), g.AWS != nil && g.AWS.ValidateLocal() != nil:
		return false
	case g.Changes:
		return g.AWS != nil && g.AWS.CanPropose() || g.AWS == nil && g.Kubernetes != nil
	default:
		return (g.AWS != nil) != (g.Kubernetes != nil)
	}
}

func outside(args []string, source string) Request {
	d := policy.Decide(policy.Builtin("policy.scope", 1), ActionName(args), "policy.scope", "", policy.Denied("Operation outside this session"))
	d.Scope = &policy.Scope{Source: source}
	return Request{Decision: d}
}

func (g Grants) Rules(source string) policy.Snapshot {
	if !g.valid() {
		return policy.Effective(policy.Scope{Source: source})
	}
	if g.Database != nil {
		return g.Database.Rules(source)
	}
	if g.Git != nil {
		return g.Git.Rules(source)
	}
	if !g.Changes {
		if g.Kubernetes != nil {
			return g.Kubernetes.Rules(source)
		}
		if g.AWS != nil {
			return g.AWS.Rules(source)
		}
	}
	return changes.SessionRules(g.AWS, g.Kubernetes, source)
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
	Git       *git.Request
	Proposal  []changes.Spec
	ChangeID  string
}

func (g Grants) Compile(args []string, source string) Request {
	s := g.Rules(source)
	return g.compile(args, s).bind(s)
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
		d := policy.Decide(policy.Builtin("policy.scope", 1), r.Decision.Action, "policy.scope", "", policy.ScopeError("No matching permission in the selected grant"))
		d.Scope, d.PolicyDigest = &s.Scope, r.Decision.PolicyDigest
		return Request{Decision: d}
	}
	r.rule = rule
	return r
}

func (g Grants) compile(args []string, s policy.Snapshot) Request {
	source := s.Scope.Source
	if !g.valid() {
		return outside(args, source)
	}
	var r Request
	switch {
	case g.Database != nil:
		query, d := g.Database.Compile(args, source)
		r.Decision, r.Query = d, &query
		if query.Relation != "" {
			r.Requested = []policy.Resource{{Kind: "relation", Name: query.Relation}}
		}
	case g.Git != nil:
		op, d := g.Git.Compile(args, source)
		r.Decision, r.Git = d, &op
		if op.Verb == "push" {
			r.Requested = []policy.Resource{{Kind: "branch", Name: op.Branch}}
		}
	case g.Kubernetes != nil && (!g.Changes || len(args) > 0 && args[0] == "kubectl"):
		op, d := g.Kubernetes.Compile(args, source)
		r.Decision, r.Kube, r.Requested = d, &op, op.Requested()
	case g.Changes && len(args) > 0 && args[0] == "changes":
		r.Proposal, r.Decision = changes.Compile(s, args)
		if r.Decision.Effect == policy.Allow && r.Decision.Action == "changes status" {
			r.ChangeID = args[2]
		}
	case g.AWS != nil:
		op, d := g.AWS.Compile(args, source)
		if g.Changes && !aws.ChangeRead(d.Action) {
			d = policy.Decide(policy.Builtin("changes.read", 1), d.Action, "changes.read", "", policy.Denied("Only ECS service reads are enabled in this change session"))
			scope := g.AWS.PreviewScope(source)
			d.Scope = &scope
			op = aws.Read{}
		}
		r.Decision, r.AWS, r.Requested = d, &op, op.Requested
	default:
		return outside(args, source)
	}
	return r
}

// Guard is applied when a saved grant has been revoked or no longer
// matches the host binding. No proposed targets survive this denial.
func (r Request) Guard(err error) Request {
	if err == nil {
		return r
	}
	d := policy.Decide(r.Decision.Ref, r.Decision.Action, "grant.changed", "", err)
	d.Scope, d.PolicyDigest = r.Decision.Scope, r.Decision.PolicyDigest
	return Request{Decision: d}
}

func (g Grants) Preview(args []string, source string) Request {
	s := g.Rules(source)
	return g.preview(args, s).bind(s)
}

func (g Grants) preview(args []string, s policy.Snapshot) Request {
	source := s.Scope.Source
	if !g.valid() || len(args) == 0 {
		return outside(args, source)
	}
	switch {
	case args[0] == "aws":
		if g.AWS != nil {
			return g.compile(args[1:], s)
		}
		return outside(args[1:], source)
	case args[0] == "git" && g.Git != nil:
		return Request{Decision: g.Git.Preview(args, source)}
	case args[0] == "changes" && g.Changes,
		args[0] == "kubectl" && g.Kubernetes != nil,
		g.Database != nil && args[0] == string(g.Database.Kind()):
		return g.compile(args, s)
	}
	return outside(args, source)
}
