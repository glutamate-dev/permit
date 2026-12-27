package changes

import (
	"slices"

	"github.com/glutamate-dev/permit/internal/policy"
)

// Compile validates the static proposal only. The broker performs live
// inspection before it offers a concrete plan for approval.
func Compile(snapshot policy.Snapshot, args []string) ([]Spec, policy.Decision) {
	var specs []Spec
	var err error
	verb := "unknown"
	switch {
	case slices.Equal(args, []string{"changes", "scope"}):
		verb = "scope"
	case len(args) == 3 && args[0] == "changes" && args[1] == "status" && IDPattern.MatchString(args[2]):
		verb = "status"
	case len(args) == 3 && args[0] == "changes" && args[1] == "propose":
		verb = "propose"
		specs, err = ParseProposal(args[2])
		rule, ok := snapshot.Lookup("changes.propose")
		if !ok || rule.Effect != policy.Review || !slices.Contains(rule.Requires, "host_approval") {
			err = policy.ScopeError("No host-reviewed proposal permission in this session")
			break
		}
		for _, s := range specs {
			strategy, ok := StrategyFor(s.Platform)
			if !ok || !strategy.available(snapshot) {
				err = policy.ScopeError("Required rollout or recovery strategy outside this session")
				break
			}
		}
	default:
		if len(args) > 1 && slices.Contains([]string{"propose", "scope", "status", "approve", "reject", "review", "rollback"}, args[1]) {
			verb = args[1]
		}
		err = policy.Denied("Use permit changes help. Direct writes and agent approvals are blocked")
	}
	action := "changes " + verb
	if verb == "unknown" {
		action = "unknown"
	}
	d := snapshot.Resolve("changes."+verb, action, "Read within the approved change scope", err)
	if err != nil || d.Effect == policy.Deny {
		return nil, d
	}
	if verb == "propose" {
		d.Reason = "Proposal requires live inspection and separate host approval. A return to zero also requires confirmation"
		d.Requires = append(slices.Clone(d.Requires), "check_recovery_to_zero")
		for _, s := range specs {
			d.Strategies = includeStrategy(d.Strategies, s.Platform)
			if s.Count != nil && *s.Count == 0 && !slices.Contains(d.Requires, "confirm_scale_to_zero") {
				d.Requires = append(d.Requires, "confirm_scale_to_zero")
			}
		}
	}
	return specs, d
}
