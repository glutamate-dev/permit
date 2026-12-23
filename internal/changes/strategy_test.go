package changes

import (
	"slices"
	"testing"

	"github.com/glutamate-dev/permit/internal/policy"
)

func TestProposalRequiresBothStrategiesAndHostReview(t *testing.T) {
	for _, platform := range []string{"ecs", "kube"} {
		t.Run(platform, func(t *testing.T) {
			selected := func() policy.Snapshot {
				return policy.Effective(policy.Scope{Source: "session"}, Rules(platform)...)
			}
			s := selected()
			strategy, ok := StrategyFor(platform)
			if !ok || !strategy.available(s) || !s.Valid() {
				t.Fatal("invalid strategy", platform)
			}
			propose, _ := s.Lookup("changes.propose")
			args := []string{"changes", "propose", propose.Example}
			steps, d := Compile(s, args)
			if len(steps) != 1 || steps[0].Platform != platform || d.Effect != policy.Review ||
				!slices.Equal(d.Strategies, []policy.Ref{strategy.Rollout, strategy.Recovery}) ||
				!slices.Contains(d.Requires, "host_approval") {
				t.Fatal(steps, d)
			}
			if _, d := Compile(s, []string{"changes", "propose", propose.Blocked}); d.ErrorValue() == nil {
				t.Fatal("accepted blocked example")
			}
			for _, id := range []string{strategy.Rollout.ID, strategy.Recovery.ID, propose.ID} {
				s := selected()
				index := slices.IndexFunc(s.Rules, func(r policy.Rule) bool { return r.ID == id })
				if index < 0 {
					t.Fatal("missing rule", id)
				}
				s.Rules = slices.Delete(s.Rules, index, index+1)
				if specs, d := Compile(s, args); len(specs) != 0 || d.Effect != policy.Deny {
					t.Fatal("authorized with missing rule", id, d)
				}
				s = selected()
				s.Rules[index].Effect = policy.Allow
				if specs, d := Compile(s, args); len(specs) != 0 || d.Effect != policy.Deny {
					t.Fatal("allowed skipping review", id, d)
				}
				if id != propose.ID {
					s = selected()
					s.Rules[index].Revision++
					if specs, d := Compile(s, args); len(specs) != 0 || d.Effect != policy.Deny {
						t.Fatal("used a mismatched strategy revision", id, d)
					}
				}
			}
		})
	}
}
