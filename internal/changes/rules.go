package changes

import (
	"fmt"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/policy"
)

func Rules() []policy.Rule {
	rules := ECS().Rules()
	return append(rules,
		policy.Rule{
			Ref: policy.Builtin("changes.propose", 2), Action: "changes propose",
			Capability: "changes.propose", Effect: policy.Review,
			Requires: []string{"live_preconditions", "host_approval"},
			Limits: []string{
				fmt.Sprintf("1..%d unique targets in order", MaxSteps),
				fmt.Sprintf("0..%d tasks", maxCount),
				fmt.Sprintf("up to %d input bytes", MaxProposalBytes),
				"confirm zero for each target in either direction",
			},
			Example: rules[0].Example, Blocked: rules[0].Blocked,
		},
		policy.Rule{
			Ref: policy.Builtin("changes.scope", 2), Action: "changes scope",
			Capability: "changes.scope", Effect: policy.Allow,
			Fields:  []string{"maxTargets", "approvalRequired", "ecsCluster"},
			Example: "permit changes scope", Blocked: "permit changes approve ID",
		},
		StatusRule(),
	)
}

// StatusRule stays available when proposals are switched off, so that an
// agent can still learn the outcome of a set it already submitted.
func StatusRule() policy.Rule {
	return policy.Rule{
		Ref: policy.Builtin("changes.status", 1), Action: "changes status",
		Capability: "changes.status", Effect: policy.Allow,
		Limits:  []string{"current session only"},
		Fields:  []string{"request", "id", "digest", "state", "steps", "feedback", "guidance"},
		Example: "permit changes status ID", Blocked: "permit changes rollback ID",
	}
}

// planRules describes the authority one plan depends on. Its digest is part
// of the plan and of retained recovery records, independent of any other
// access the session has.
func planRules(ecs aws.Scope) policy.Snapshot {
	base := ecs.Rules("session")
	rules := Rules()
	for _, r := range base.Rules {
		if aws.ChangeRead(r.Action) {
			rules = append(rules, r)
		}
	}
	result := policy.Effective(base.Scope, rules...)
	result.Excluded = base.Excluded
	return result
}
