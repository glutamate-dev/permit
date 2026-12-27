package broker

import (
	"context"
	"time"

	"github.com/glutamate-dev/permit/internal/changes"
)

func (e *queuedChange) guard(i int) changes.Restoration {
	return changes.Restoration{Original: e.plan.Steps[i], Accepted: e.Accepted[i]}
}

// Restore independent targets in reverse application order. A lost reply
// stops the loop immediately, including when the lost reply was to a restore.
func (q *changeQueue) rollback(ctx context.Context, e *queuedChange, created time.Time, reviewed changes.RollbackReview) string {
	manual := reviewed != nil
	if q.update(e, -1, "rolling_back") != nil {
		return "partial"
	}
	outcome := "rolled_back"
	for i := len(e.plan.Steps) - 1; i >= 0; i-- {
		if !e.Candidate(i, manual) {
			if e.Receipt.Results[i].Rollback == "count_restored" {
				outcome = "partial"
			}
			continue
		}
		if ctx.Err() != nil {
			return "partial"
		}
		r := e.guard(i)
		r.RequireFailure = !manual && e.Receipt.Results[i].State == "rollout_failed"
		if _, ok := r.Original.Inverse(); !ok {
			if q.update(e, i, "irreversible") != nil {
				return "partial"
			}
			outcome = "partial"
			continue
		}
		if manual && reviewed[i] == "" || !manual && r.Accepted == "" {
			if q.update(e, i, "rollback_blocked") != nil {
				return "partial"
			}
			outcome = "partial"
			continue
		}
		step, err := e.target.restore(r, created)
		if err != nil || !step.Executable() || manual && changes.Digest(step.Preview) != reviewed[i] {
			if q.update(e, i, "rollback_blocked") != nil {
				return "partial"
			}
			if r.RequireFailure {
				return "partial"
			}
			outcome = "partial"
			continue
		}
		if ctx.Err() != nil || q.update(e, i, "rolling_back") != nil {
			return "partial"
		}
		write := writeStep(step)
		state := write.Restore
		if state == "checking_restore" {
			if q.record(e, i, state, write.Accepted) != nil {
				return "partial"
			}
			if result := q.verify(ctx, step, write.Accepted); result != changes.Ready {
				q.update(e, i, changes.RecoveryCheckState(result))
				return "partial"
			}
			state = "rolled_back"
			if r.Original.Spec.Restart {
				state = "count_restored"
			}
		}
		if q.update(e, i, state) != nil || state == "rollback_unconfirmed" || r.RequireFailure && state == "rollback_blocked" {
			return "partial"
		}
		if state != "rolled_back" {
			outcome = "partial"
		}
	}
	return outcome
}
