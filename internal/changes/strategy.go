package changes

import (
	"slices"

	"github.com/glutamate-dev/permit/internal/policy"
)

// A strategy describes how the host carries out an approved step. A
// strategy reference alone never authorizes a provider call.
type Strategy struct {
	Platform      string
	Rollout       policy.Ref
	Recovery      policy.Ref
	Permissions   []string
	Preconditions []string
	Ready         string
}

func StrategyFor(platform string) (Strategy, bool) {
	switch platform {
	case "ecs":
		return Strategy{
			Platform:    "ecs",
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
		}, true
	case "kube":
		return Strategy{
			Platform:    "kube",
			Rollout:     policy.Builtin("kube.deployment", 1),
			Recovery:    policy.Builtin("kube.restore", 1),
			Permissions: []string{"deployments.get", "deployments.patch"},
			Preconditions: []string{
				"one granted namespace",
				"unpaused Deployment, degraded workloads eligible",
				"same UID and resource version at patch time",
				"same image repository for deployments",
			},
			Ready: "The controller must observe the expected generation with all requested replicas updated, ready and available.",
		}, true
	}
	return Strategy{}, false
}

func (s Strategy) Rules() []policy.Rule {
	example := "ecs worker desired=3"
	if s.Platform == "kube" {
		example = "kube worker replicas=3"
	}
	limits := append(slices.Clone(s.Preconditions),
		"host approval and per-target zero confirmation",
		"recheck the complete set and each target before writing",
		"verify readiness before the next step",
		"readiness timeout "+ReadinessTimeout.String(),
		s.Ready)
	return []policy.Rule{
		{
			Ref: s.Rollout, Action: s.Platform + " rollout",
			Capability: "changes.rollout", Effect: policy.Review,
			Requires: s.Permissions, Limits: limits,
			Example: example, Blocked: example + " restart restart",
		},
		{
			Ref: s.Recovery, Action: s.Platform + " restore",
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
	for _, ref := range []policy.Ref{s.Rollout, s.Recovery} {
		rule, ok := snapshot.Lookup(ref.ID)
		if !ok || rule.Ref != ref || rule.Effect != policy.Review {
			return false
		}
	}
	return true
}

// Keep the strategy order identical in explanations and approved plans.
func includeStrategy(refs []policy.Ref, platform string) []policy.Ref {
	s, ok := StrategyFor(platform)
	if !ok || slices.Contains(refs, s.Rollout) {
		return refs
	}
	return append(refs, s.Rollout, s.Recovery)
}
