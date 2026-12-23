package changes

import (
	"errors"
	"slices"

	"github.com/glutamate-dev/permit/internal/policy"
)

var ErrTransition = errors.New("invalid change history transition")

// Progress is a projection of durable change events. The live worker, status
// and manual recovery all advance the same state machine. Feedback lives
// only in the active receipt and is deliberately absent from the log.
type Progress struct {
	Receipt     Receipt
	Digest      string
	Approved    bool
	Accepted    [MaxSteps]string
	Actions     [MaxSteps]string
	Manual      string
	confirmed   []Confirmation
	nextRestore int // 1-based step, zero when recovery must stop
}

// Advance never mutates the previous state. The live broker can validate
// the transition before appending, then publish it only after fsync.
func (p Progress) Advance(request string, a Event) (Progress, error) {
	if !a.Valid() || !policy.RequestID.MatchString(request) {
		return p, ErrTransition
	}
	if p.Receipt.ID == "" {
		if a.State != "pending" || a.Step != 0 || a.Manual != "" {
			return p, ErrTransition
		}
		p.Receipt = Receipt{ID: a.ID, Request: request, State: a.State, Digest: a.Digest}
		p.Digest = a.Digest
		return p, nil
	}
	if p.Receipt.ID != a.ID || p.Receipt.Request != request || p.Digest != a.Digest {
		return p, ErrTransition
	}
	if a.Step == 0 {
		return p.group(a)
	}
	if a.Manual != p.Manual {
		return p, ErrTransition
	}
	i := a.Step - 1
	if a.State == "waiting" {
		if p.Receipt.State != "pending" || i != len(p.Receipt.Results) {
			return p, ErrTransition
		}
		for _, step := range p.Receipt.Results {
			if step.Target == a.Target {
				return p, ErrTransition
			}
		}
		target := Result{Target: a.Target, State: a.State, Zero: a.Zero}
		if a.Scale != nil {
			counts := *a.Scale
			target.Scale = &counts
		}
		p.Receipt.Results = append(slices.Clone(p.Receipt.Results), target)
		p.Actions[i] = a.Action
		return p, nil
	}
	if i >= len(p.Receipt.Results) || p.Actions[i] != a.Action {
		return p, ErrTransition
	}
	step := p.Receipt.Results[i]
	if step.Target != a.Target || step.Zero != a.Zero {
		return p, ErrTransition
	}
	switch {
	case a.State == "skipped":
		if step.State != "waiting" {
			return p, ErrTransition
		}
		step.State = a.State
	case RollbackState(a.State):
		if p.Receipt.State != "rolling_back" || a.Step != p.nextRestore || !restoreTransition(step.Rollback, a.State) {
			return p, ErrTransition
		}
		if a.State == "rolling_back" && step.Zero == "rollback" && !slices.Contains(p.confirmed, Confirmation{Target: step.Target, Direction: "rollback"}) {
			return p, ErrTransition
		}
		switch a.State {
		case "rolling_back", "checking_restore":
			// A dispatched write must resolve before moving to another step.
		case "rollback_unconfirmed", "restore_unknown", "restore_timeout", "restore_drift", "restore_failed":
			p.nextRestore = 0
		case "rollback_blocked":
			if a.Manual == "" && step.State == "rollout_failed" {
				p.nextRestore = 0
				break
			}
			fallthrough
		default:
			p.nextRestore = p.previousCandidate(i)
		}
		step.Rollback = a.State
	case p.Receipt.State == "approved" && forwardTransition(step.State, a.State):
		if a.State == "applying" {
			for _, prev := range p.Receipt.Results[:i] {
				if prev.State != "applied" {
					return p, ErrTransition
				}
			}
		}
		if a.State == "verifying" {
			p.Accepted[i] = a.Accepted
		}
		if a.State == "applied" && (p.Accepted[i] == "" || a.Accepted != p.Accepted[i]) {
			return p, ErrTransition
		}
		step.State = a.State
	default:
		return p, ErrTransition
	}
	p.Receipt.Results = slices.Clone(p.Receipt.Results)
	p.Receipt.Results[i] = step
	return p, nil
}

func (p Progress) group(a Event) (Progress, error) {
	state := p.Receipt.State
	if a.Manual != "" && a.State == "rolling_back" && p.Approved {
		// A new host review may follow a crashed forward or recovery worker.
		if state == "approved" || state == "rolling_back" {
			p = p.Interrupted()
			state = p.Receipt.State
		}
		if !RecoverableState(state) {
			return p, ErrTransition
		}
		for _, item := range a.ConfirmedZero {
			if item.Direction != "rollback" || !slices.ContainsFunc(p.Receipt.Results, func(r Result) bool { return r.Target == item.Target && r.Zero == "rollback" }) {
				return p, ErrTransition
			}
		}
		p.confirmed = slices.Clone(a.ConfirmedZero)
		p.Manual = a.Manual
		p.nextRestore = p.previousCandidate(len(p.Receipt.Results))
		p.Receipt.State = a.State
		return p, nil
	}
	if p.Manual != a.Manual {
		return p, ErrTransition
	}
	switch state {
	case "pending":
		switch a.State {
		case "approved":
			if len(p.Receipt.Results) == 0 {
				return p, ErrTransition
			}
			var needed []Confirmation
			for _, r := range p.Receipt.Results {
				if r.Zero != "" {
					needed = append(needed, Confirmation{Target: r.Target, Direction: r.Zero})
				}
				if r.State != "waiting" {
					return p, ErrTransition
				}
			}
			if !slices.Equal(needed, a.ConfirmedZero) {
				return p, ErrTransition
			}
			p.confirmed = slices.Clone(a.ConfirmedZero)
			p.Approved = true
		case "rejected", "revise", "failed", "cancelled":
		default:
			return p, ErrTransition
		}
	case "approved":
		switch a.State {
		case "applied":
			for _, r := range p.Receipt.Results {
				if r.State != "applied" {
					return p, ErrTransition
				}
			}
		case "rolling_back":
			p.nextRestore = p.previousCandidate(len(p.Receipt.Results))
			if p.nextRestore == 0 || !p.automaticRecovery() {
				return p, ErrTransition
			}
		case "failed", "partial", "unconfirmed", "cancelled", "stale", "blocked", "denied":
		default:
			return p, ErrTransition
		}
	case "rolling_back":
		if a.State != "rolled_back" && a.State != "partial" {
			return p, ErrTransition
		}
		if a.State == "rolled_back" {
			for i := range p.Receipt.Results {
				if p.Candidate(i, p.Manual != "") {
					return p, ErrTransition
				}
			}
		}
	default:
		return p, ErrTransition
	}
	p.Receipt.State = a.State
	return p, nil
}

func forwardTransition(before, after string) bool {
	switch before {
	case "waiting":
		return after == "applying" || after == "stale" || after == "blocked"
	case "applying":
		return slices.Contains([]string{"verifying", "blocked", "denied", "stale", "unconfirmed"}, after)
	case "verifying":
		return slices.Contains([]string{"applied", "rollout_failed", "verify_timeout", "verify_drift", "verify_unknown"}, after)
	}
	return false
}

func restoreTransition(before, after string) bool {
	switch after {
	case "rolling_back", "irreversible":
		return before != "rolled_back" && before != "count_restored" && before != "rolling_back" && before != "checking_restore"
	case "rollback_blocked":
		return before != "checking_restore"
	case "checking_restore", "rollback_denied", "rollback_unconfirmed":
		return before == "rolling_back"
	case "rolled_back", "count_restored", "restore_failed", "restore_drift", "restore_unknown", "restore_timeout":
		return before == "checking_restore"
	}
	return false
}

// Only deterministic refusal, drift or confirmed failure can start
// automatic recovery. Timeouts and unknown outcomes always stop writes.
func AutomaticRecovery(reason string) bool {
	return reason == "stale" || reason == "denied" || reason == "rollout_failed"
}

// Recovery can begin only after a definite reason to stop, with no lost
// replies or uncertain observations elsewhere in the set.
func (p Progress) automaticRecovery() bool {
	trigger := false
	for _, r := range p.Receipt.Results {
		switch {
		case AutomaticRecovery(r.State):
			trigger = true
		case r.State == "waiting" || r.State == "applied" || r.State == "skipped":
		default:
			return false
		}
	}
	return trigger
}

func (p Progress) previousCandidate(before int) int {
	for i := before - 1; i >= 0; i-- {
		if p.Candidate(i, p.Manual != "") {
			return i + 1
		}
	}
	return 0
}

func (p Progress) Candidate(i int, manual bool) bool {
	if i < 0 || i >= len(p.Receipt.Results) {
		return false
	}
	r := p.Receipt.Results[i]
	if r.Rollback == "rolled_back" || r.Rollback == "count_restored" {
		return false
	}
	return r.State == "applied" || r.State == "rollout_failed" || manual && slices.Contains([]string{"applying", "unconfirmed", "verifying", "verify_unknown", "verify_drift", "verify_timeout"}, r.State)
}

// Interrupted derives missing outcomes only after the writer is gone.
// A dispatch alone is never evidence that a provider accepted a write.
func (p Progress) Interrupted() Progress {
	switch p.Receipt.State {
	case "pending":
		p.Receipt.State = "cancelled"
	case "approved", "rolling_back":
		p.Receipt.State = "interrupted"
	default:
		return p
	}
	p.Receipt.Results = slices.Clone(p.Receipt.Results)
	for i, r := range p.Receipt.Results {
		switch r.State {
		case "waiting":
			r.State = "cancelled"
		case "applying":
			r.State = "unconfirmed"
		case "verifying":
			r.State = "verify_unknown"
		}
		switch r.Rollback {
		case "rolling_back":
			r.Rollback = "rollback_unconfirmed"
		case "checking_restore":
			r.Rollback = "restore_unknown"
		}
		p.Receipt.Results[i] = r
	}
	return p
}

func (p Progress) Matches(plan Plan) bool {
	if !p.Approved || p.Receipt.Request != plan.Request || p.Digest != Digest(plan) || len(p.Receipt.Results) != len(plan.Steps) {
		return false
	}
	for i, step := range plan.Steps {
		r := p.Receipt.Results[i]
		scale := step.Scale()
		if (scale == nil) != (r.Scale == nil) || scale != nil && *scale != *r.Scale {
			return false
		}
		if step.Spec.Target() != r.Target || step.Spec.Action() != p.Actions[i] || step.ZeroDirection(false) != r.Zero {
			return false
		}
	}
	return true
}
