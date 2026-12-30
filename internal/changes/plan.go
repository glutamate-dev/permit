package changes

import (
	"regexp"
	"slices"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/policy"
)

var IDPattern = regexp.MustCompile(`^cs-[a-z2-7]{16}$`)

const PlanSchema = 1

// Plan is the immutable preview published for review. The broker executes
// from its in-memory copy, never from a path supplied by a client.
type Plan struct {
	Schema       int
	PolicyDigest string
	AccessDigest string // all rules of the session at submission
	Rule         policy.Ref
	Strategies   []policy.Ref

	Request                       string
	ID, Session, Agent, Workspace string
	Created                       time.Time
	ECS                           aws.Scope
	Steps                         []Preview
}

type Decision struct {
	Schema                       int
	ID, Digest, Choice, Feedback string
	ConfirmedZero                []Confirmation `json:",omitempty"`
}

// Confirmation is bound to the exact target and direction in the plan.
// A generic approval cannot replace these per-target confirmations.
type Confirmation struct {
	Target    string `json:"target"`
	Direction string `json:"direction"`
}

type Scale struct {
	Before int `json:"before"`
	After  int `json:"after"`
}

func (x Preview) Scale() *Scale {
	if x.Spec.Count == nil {
		return nil
	}
	return &Scale{Before: x.Before, After: *x.Spec.Count}
}

type Result struct {
	Scale    *Scale `json:"scale,omitempty"`
	Zero     string `json:"zeroConfirmation,omitempty"`
	Target   string `json:"target"`
	State    string `json:"state"`
	Rollback string `json:"rollback,omitempty"`
}

type Receipt struct {
	Request  string   `json:"request"`
	Digest   string   `json:"digest"`
	ID       string   `json:"id"`
	State    string   `json:"state"`
	Results  []Result `json:"steps"`
	Feedback string   `json:"feedback,omitempty"`
	Guidance string   `json:"guidance,omitempty"`
}

// Bind records the exact proposal, scope, rules and strategy revisions
// in the plan digest. Reopening with changed definitions requires review.
func (p *Plan) Bind(request string) {
	p.Schema, p.Request = PlanSchema, request
	rules := planRules(p.ECS)
	p.PolicyDigest = rules.Digest()
	proposal, _ := rules.Lookup("changes.propose")
	p.Rule = proposal.Ref
	p.Strategies = ECS().refs()
}

func (p Plan) current() bool {
	if p.Schema != PlanSchema || !policy.RequestID.MatchString(p.Request) || !p.Rule.Valid() {
		return false
	}
	expected := p
	expected.Bind(p.Request)
	return expected.PolicyDigest == p.PolicyDigest && expected.Rule == p.Rule && slices.Equal(p.Strategies, expected.Strategies)
}

func (p Plan) Authorizes(d Decision) bool {
	return p.Valid() && d.Valid() && p.ID == d.ID && Digest(p) == d.Digest &&
		(d.Choice != "approve" || slices.Equal(d.ConfirmedZero, p.ZeroTargets(nil)))
}
