// Package access composes the operator's approved access and compiles the
// same request for offline preview and live dispatch. It has no provider
// clients or storage.
package access

import (
	"slices"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/policy"
)

// Grants is selected on the host. The client cannot provide or switch it.
type Grants struct {
	AWS *aws.Scope
	// ChangeECS names the one cluster that a proposal may target.
	ChangeECS    string
	ChangeStatus bool
	// Off lists rules and single reads that the operator disabled.
	Off []string
	// Unavailable explains why access that is switched on cannot be used,
	// keyed by the first word of a request. The hints are static host text
	// and may reach the client.
	Unavailable map[string]string
}

// reads applies the switches to the scope. Single reads have no rule of their
// own, so removing rules alone would not exclude them.
func (g Grants) reads() aws.Scope { return g.AWS.Without(g.Off) }

// A partially initialized scope or a proposal cluster outside it
// invalidates the whole set.
func (g Grants) valid() bool {
	if g.AWS != nil && g.AWS.ValidateLocal() != nil {
		return false
	}
	if g.ChangeECS != "" {
		if g.AWS == nil {
			return false
		}
		if _, err := g.reads().PinECS(g.ChangeECS); err != nil {
			return false
		}
	}
	return true
}

var labels = map[string]string{"aws": "AWS access", "changes": "Proposing changes"}

func (g Grants) outside(args []string, source string) Request {
	condition, err := "policy.scope", policy.Denied("Operation outside this session")
	if len(args) > 0 {
		name, known := labels[args[0]]
		if hint := g.Unavailable[args[0]]; hint != "" {
			condition, err = "access.unavailable", policy.ScopeError(hint)
		} else if known {
			err = policy.Denied(name + " is switched off for this checkout. Only the operator can enable it with permit access")
		}
	}
	d := policy.Decide(policy.Builtin("policy.scope", 1), ActionName(args), condition, "", err)
	d.Scope = &policy.Scope{Source: source}
	return Request{Decision: d}
}

func (g Grants) Rules(source string) policy.Snapshot {
	scope := policy.Scope{Source: source}
	if !g.valid() {
		return policy.Effective(scope)
	}
	var rules []policy.Rule
	var excluded []string
	if g.AWS != nil {
		reads := g.reads().Rules(source)
		scope, rules, excluded = reads.Scope, slices.Clone(reads.Rules), slices.Clone(reads.Excluded)
	}
	var scopes map[string]policy.Scope
	if g.ChangeECS != "" {
		rules = append(rules, changes.Rules()...)
		scopes = map[string]policy.Scope{"aws": scope, "changes": {Source: source, Cluster: g.ChangeECS}}
		scope = policy.Scope{Source: source}
	} else if g.ChangeStatus {
		rules = append(rules, changes.StatusRule())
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
// operation receipts may cross into history.
type Request struct {
	rule      policy.Rule
	Decision  policy.Decision
	Requested []policy.Resource
	AWS       *aws.Read
	Proposal  []changes.Spec
	ChangeID  string
}

// Compile takes "aws" or "changes" as the first word. A preview uses the
// same path, so it cannot differ from the live decision.
func (g Grants) Compile(args []string, source string) Request {
	s := g.Rules(source)
	return g.compile(args, s).bind(s)
}

// Even a successful parse needs an exact match in the effective snapshot.
// This also supplies the public metadata used in an explanation.
func (r Request) bind(s policy.Snapshot) Request {
	r.Decision.PolicyDigest = s.Digest()
	if r.Decision.ErrorValue() != nil {
		return r
	}
	rule, ok := s.Lookup(r.Decision.ID)
	if !ok || rule.Ref != r.Decision.Ref || !rule.Covers(r.Decision.Action) || rule.Effect != r.Decision.Effect {
		hint := "No matching permission in this session"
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

func (g Grants) compile(args []string, s policy.Snapshot) Request {
	source := s.Scope.Source
	if !g.valid() || len(args) == 0 {
		return g.outside(args, source)
	}
	var r Request
	switch {
	case args[0] == "aws" && g.AWS != nil:
		op, d := g.reads().Compile(args[1:], source)
		r.Decision, r.AWS, r.Requested = d, &op, op.Requested
	case args[0] == "changes" && (g.ChangeECS != "" || g.ChangeStatus && len(args) > 1 && args[1] == "status"):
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
