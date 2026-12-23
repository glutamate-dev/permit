package policy

import (
	"errors"
	"strings"
)

// Decision contains safe feedback only. A compiled request and any data
// needed to execute it stay with the provider. Review permits inspection
// and submission of a plan, never the write itself.
type Decision struct {
	Ref
	PolicyDigest string   `json:"policyDigest,omitempty"`
	Effect       Effect   `json:"decision"`
	Action       string   `json:"action"`
	Code         string   `json:"code"`
	Condition    string   `json:"condition"`
	Reason       string   `json:"reason"`
	Next         string   `json:"next"`
	Scope        *Scope   `json:"scope,omitempty"`
	Requires     []string `json:"requires,omitempty"`
	Strategies   []Ref    `json:"strategies,omitempty"`
}

func Decide(ref Ref, action, condition, reason string, err error) Decision {
	d := Decision{Ref: ref, Effect: Allow, Action: action, Code: "allow", Condition: condition, Reason: reason, Next: "run_request"}
	if err == nil {
		return d
	}
	d.Effect, d.Code, d.Reason, d.Next = Deny, Code(err), "Request outside permitted scope", "check_rules"
	if d.Code == "usage" {
		d.Effect, d.Next = Invalid, "correct_request"
	}
	var problem *Problem
	if errors.As(err, &problem) {
		d.Reason = problem.Hint
	}
	return d
}

func (d Decision) ErrorValue() error {
	if d.Effect == Allow || d.Effect == Review {
		return nil
	}
	return &Problem{Code: d.Code, Hint: d.Reason}
}

func (d Decision) Valid() bool {
	if d.PolicyDigest != "" && !DigestPattern.MatchString(d.PolicyDigest) || d.Scope != nil && !d.Scope.Valid() {
		return false
	}
	if !printable(d.Reason) || d.Reason == "" || !actionName.MatchString(d.Action) {
		return false
	}
	for _, req := range d.Requires {
		if !identifier.MatchString(strings.ReplaceAll(req, "_", "-")) {
			return false
		}
	}
	if !d.Ref.Valid() || !identifier.MatchString(d.Condition) || !identifier.MatchString(strings.ReplaceAll(d.Next, "_", "-")) ||
		len(d.Action) == 0 || len(d.Action) > 96 || len(d.Reason) > 1024 {
		return false
	}
	for _, r := range d.Strategies {
		if !r.Valid() {
			return false
		}
	}
	switch d.Effect {
	case Allow:
		return d.Code == "allow"
	case Review:
		return d.Code == "review" && len(d.Requires) > 0
	case Invalid:
		return d.Code == "usage"
	case Deny:
		return d.Code == "scope" || d.Code == "policy" || d.Code == "failed"
	}
	return false
}

// Resolve applies the selected grant after request validation. There is
// deliberately no default grant when an operation is missing.
func (s Snapshot) Resolve(id, action, reason string, err error) Decision {
	rule, ok := s.Lookup(id)
	if !ok || rule.Action != action || (rule.Effect != Allow && rule.Effect != Review) {
		if err == nil {
			err = ScopeError("Operation outside the selected grant")
		}
		rule.Ref = Builtin(id, 1)
		if !rule.Ref.Valid() {
			rule.Ref = Builtin("policy.unknown", 1)
		}
	}
	condition := id
	if err != nil {
		condition += "." + Code(err)
	}
	d := Decide(rule.Ref, action, condition, reason, err)
	d.Scope = &s.Scope
	if err == nil && rule.Effect == Review {
		d.Effect, d.Code, d.Next = Review, "review", "check_status"
		d.Requires = rule.Requires
	}
	return d
}

func (s Scope) Valid() bool {
	if s.Source != "session" && s.Source != "checkout" && s.Source != "hypothetical" && s.Source != "grant" {
		return false
	}
	for _, v := range []string{s.Preset, s.Grant, s.Region, s.Cluster, s.Account, s.Namespace, s.Database, s.Remote} {
		if len(v) > 255 || strings.IndexFunc(v, func(r rune) bool { return r < 32 || r > 126 }) != -1 {
			return false
		}
	}
	return true
}
