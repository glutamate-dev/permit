package audit

import (
	"cmp"
	"os"
	"slices"

	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/policy"
)

// One proposal request can create at most one plan. A repeat submission
// or a status query links to that original request, even in a filtered view.
type proposalTrace struct {
	decision    policy.Decision
	inspections []string
	id          string
	submitted   bool
}

func (s *SessionSummary) linkProposal(e Event) error {
	p := s.proposals[e.Request]
	if d := e.Decision; d != nil && d.Effect == policy.Review && d.Action == "changes propose" {
		if p != nil || s.Provider != "changes" && s.Provider != "session" {
			return ErrHistory
		}
		s.proposals[e.Request] = &proposalTrace{decision: *d}
	}
	if e.Kind == "result" && p != nil {
		if p.id != "" || len(p.inspections) >= changes.MaxSteps {
			return ErrHistory
		}
		operation := e.Operation
		if e.Status != "ok" {
			operation = ""
		}
		p.inspections = append(p.inspections, operation)
	}
	if c := e.Change; c != nil {
		if p == nil {
			return ErrHistory
		}
		if c.State == "pending" && p.id == "" {
			p.id = c.ID
		}
		if p.id != c.ID {
			return ErrHistory
		}
	}
	if e.ChangeID != "" {
		original := s.proposals[e.ChangeRequest]
		if original == nil || original.id != e.ChangeID {
			return ErrHistory
		}
		if e.Status == "submitted" {
			original.submitted = true
		} else if !original.submitted {
			return ErrHistory
		}
	}
	return nil
}

// A human-readable report can show partial evidence. Recovery needs the
// complete submission, one successful inspection per approved target, and
// an uninterrupted chain of validated transitions through the last write.
func Replay(f *os.File, plan changes.Plan) (changes.Progress, error) {
	s, _, err := summarize(f, false, "", "")
	if err != nil || s.State == "incomplete" {
		return changes.Progress{}, ErrHistory
	}
	p := s.proposals[plan.Request]
	if p == nil || !p.submitted || p.id != plan.ID || p.decision.Ref != plan.Rule ||
		p.decision.PolicyDigest != cmp.Or(plan.AccessDigest, plan.PolicyDigest) ||
		!slices.Equal(p.decision.Strategies, plan.Strategies) || len(p.inspections) != len(plan.Steps) {
		return changes.Progress{}, ErrHistory
	}
	for i, step := range plan.Steps {
		if p.inspections[i] != step.Spec.Inspection() {
			return changes.Progress{}, ErrHistory
		}
	}
	progress := s.progress[plan.ID]
	if !progress.Matches(plan) {
		return changes.Progress{}, ErrHistory
	}
	return progress, nil
}
