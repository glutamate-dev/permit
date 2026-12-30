package tofu

import "github.com/glutamate-dev/permit/internal/policy"

const (
	RulePlan  = "tofu.plan"
	RuleApply = "tofu.apply"
)

// Rules describes planning and applying in an ordinary shell.
func Rules() policy.Snapshot {
	limits := []string{"an approved directory, state and lock file", "a private copy in a sandbox", "network access to AWS only"}
	return policy.Effective(policy.Scope{Source: "session"},
		policy.Rule{Ref: policy.Builtin(RulePlan, 1), Action: "tofu plan", Effect: policy.Allow, Capability: "tofu", Limits: limits,
			Example: "permit plan infra/staging", Blocked: "permit plan ../elsewhere"},
		policy.Rule{Ref: policy.Builtin(RuleApply, 1), Action: "tofu apply", Effect: policy.Allow, Capability: "tofu",
			Limits:  append(limits, "confirmed by a person at a terminal", "stops if the changes differ from the reviewed ones"),
			Example: "permit apply pl-abcdefghijklmnop", Blocked: "permit apply by an agent"})
}

// Decide records a request to plan or apply. A non-nil err refuses it.
func Decide(rule string, err error) policy.Decision {
	action, reason := "tofu plan", "Approved OpenTofu directory. Planning changes nothing"
	if rule == RuleApply {
		action, reason = "tofu apply", "Confirmed by a person at a terminal"
	}
	d := policy.Decide(policy.Builtin(rule, 1), action, rule, reason, err)
	d.Scope = &policy.Scope{Source: "session"}
	return d
}
