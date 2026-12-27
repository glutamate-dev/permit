package changes

import (
	"fmt"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/kube"
	"github.com/glutamate-dev/permit/internal/policy"
)

func Rules(platforms ...string) []policy.Rule {
	var rules []policy.Rule
	for _, platform := range platforms {
		if strategy, ok := StrategyFor(platform); ok {
			rules = append(rules, strategy.Rules()...)
		}
	}
	if len(rules) == 0 {
		return nil
	}
	return append(rules,
		policy.Rule{
			Ref: policy.Builtin("changes.propose", 1), Action: "changes propose",
			Capability: "changes.propose", Effect: policy.Review,
			Requires: []string{"live_preconditions", "host_approval"},
			Limits: []string{
				fmt.Sprintf("1..%d unique targets in order", MaxSteps),
				fmt.Sprintf("0..%d replicas or tasks", maxCount),
				fmt.Sprintf("up to %d input bytes", MaxProposalBytes),
				"confirm zero for each target in either direction",
			},
			Example: rules[0].Example, Blocked: rules[0].Blocked,
		},
		policy.Rule{
			Ref: policy.Builtin("changes.scope", 1), Action: "changes scope",
			Capability: "changes.scope", Effect: policy.Allow,
			Fields:  []string{"maxTargets", "approvalRequired", "namespace", "ecsCluster"},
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

// SessionRules describes the authority one plan depends on. Its digest is
// part of the plan and of retained recovery records, independent of any
// other access the session has.
func SessionRules(ecs *aws.Scope, k *kube.Grant, source string) policy.Snapshot {
	scope := policy.Scope{Source: source}
	var rules []policy.Rule
	var platforms, excluded []string
	if ecs != nil {
		base := ecs.Rules(source)
		scope = base.Scope
		excluded = base.Excluded
		for _, r := range base.Rules {
			if aws.ChangeRead(r.Action) {
				rules = append(rules, r)
			}
		}
		if ecs.CanPropose() {
			platforms = append(platforms, "ecs")
		}
	}
	if k != nil {
		base := k.Rules(source)
		scope.Namespace, scope.Grant = base.Scope.Namespace, base.Scope.Grant
		rules = append(rules, base.Rules...)
		platforms = append(platforms, "kube")
	}
	result := policy.Effective(scope, append(rules, Rules(platforms...)...)...)
	result.Excluded = excluded
	return result
}
