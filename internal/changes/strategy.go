package changes

import (
	"slices"

	"github.com/glutamate-dev/permit/internal/policy"
)

// A strategy describes how the host carries out an approved step. A
// strategy reference alone never authorizes a provider call.
type Strategy struct {
	Rollout       policy.Ref
	Recovery      policy.Ref
	Permissions   []string
	Preconditions []string
	Ready         string
}

// ECS is the only strategy for changes that Permit carries out itself.
func ECS() Strategy {
	return Strategy{
		Rollout:     policy.Builtin("ecs.rolling", 1),
		Recovery:    policy.Builtin("ecs.restore", 1),
		Permissions: []string{"ecs:DescribeServices", "ecs:DescribeTaskDefinition", "ecs:UpdateService"},
		Preconditions: []string{
			"one role-pinned cluster",
			"active ECS replica service with one matching primary",
			"same task family and verified task settings for deployments",
			"state can change between the last check and the update",
		},
		Ready: "The expected primary must be the only deployment with the requested tasks running and none pending.",
	}
}

func (s Strategy) refs() []policy.Ref { return []policy.Ref{s.Rollout, s.Recovery} }

func (s Strategy) Rules() []policy.Rule {
	const example = "ecs worker desired=3"
	limits := append(slices.Clone(s.Preconditions),
		"host approval and per-target zero confirmation",
		"recheck the complete set and each target before writing",
		"verify readiness before the next step",
		"readiness timeout "+ReadinessTimeout.String(),
		s.Ready)
	return []policy.Rule{
		{
			Ref: s.Rollout, Action: "ecs rollout",
			Capability: "changes.rollout", Effect: policy.Review,
			Requires: s.Permissions, Limits: limits,
			Example: example, Blocked: example + " restart restart",
		},
		{
			Ref: s.Recovery, Action: "ecs restore",
			Capability: "changes.recovery", Effect: policy.Review,
			Requires: s.Permissions,
			Limits: []string{
				"recover earlier writes on a definite refusal or stale target",
				"recheck a confirmed failed rollout first",
				"restore matching targets in reverse order and verify readiness",
				"stop automatic recovery on timeout, drift during observation or unknown outcome",
				"no write retry",
				"restarts and external effects cannot be undone",
				"manual recovery requires fresh host approval and a matching live target",
			},
			Example: "permit changes rollback ID", Blocked: "automatic recovery after an unknown write outcome",
		},
	}
}

func (s Strategy) available(snapshot policy.Snapshot) bool {
	for _, ref := range s.refs() {
		rule, ok := snapshot.Lookup(ref.ID)
		if !ok || rule.Ref != ref || rule.Effect != policy.Review {
			return false
		}
	}
	return true
}
