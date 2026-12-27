package broker

import (
	"context"
	"errors"

	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/broker/internal/kubectl"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/policy"
)

func (q *changeQueue) recheck(e *queuedChange, index int) (changes.Prepared, error) {
	want := e.plan.Steps[index]
	actual, err := e.target.inspect(want.Spec, e.plan.Created)
	if err != nil {
		// The same operation already passed inspection. A changed family,
		// image repository or login is drift. An unreadable target is not
		// evidence that any of those preconditions changed.
		if errors.Is(err, changes.ErrNoEffect) || errors.Is(err, awscli.ErrRoleChanged) || errors.Is(err, kubectl.ErrChanged) || policy.Code(err) == "scope" {
			return changes.Prepared{}, changes.ErrDrift
		}
		return changes.Prepared{}, err
	}
	if !actual.Executable() {
		return changes.Prepared{}, changes.ErrChangeState
	}
	if changes.Digest(actual.Preview) != changes.Digest(want) {
		return changes.Prepared{}, changes.ErrDrift
	}
	return actual, nil
}

// The caller must sync the dispatch event first. Do not retry a write
// or consult the acceptance callback after a failed provider call.
func writeStep(step changes.Prepared) changes.WriteOutcome {
	if err := step.Apply(); err != nil {
		return changes.ClassifyWrite(err, "")
	}
	return changes.ClassifyWrite(nil, step.Accepted())
}

// Recheck the entire set before changing anything, then refresh each
// individual precondition just before the write. There is no distributed
// transaction. Never issue another write when an outcome is uncertain.
func (q *changeQueue) apply(ctx context.Context, e *queuedChange) {
	if q.update(e, -1, "approved") != nil {
		q.finish(e, "failed", "")
		return
	}
	stop := func(i int, reason string) {
		if i > 0 {
			if changes.AutomaticRecovery(reason) && ctx.Err() == nil {
				reason = q.rollback(ctx, e, e.plan.Created, nil)
			} else {
				reason = "partial"
			}
		}
		q.finish(e, reason, "")
	}
	for i := range e.plan.Steps {
		if ctx.Err() != nil {
			stop(0, "cancelled")
			return
		}
		if _, err := q.recheck(e, i); err != nil {
			reason := changes.RecheckFailure(err)
			q.update(e, i, reason)
			stop(0, reason)
			return
		}
	}
	if err := retainRecovery(q.home, e.plan); err != nil {
		q.finish(e, "failed", "")
		return
	}
	for i := range e.plan.Steps {
		if ctx.Err() != nil {
			stop(i, "cancelled")
			return
		}
		step, err := q.recheck(e, i)
		if err != nil {
			reason := changes.RecheckFailure(err)
			q.update(e, i, reason)
			stop(i, reason)
			return
		}
		if ctx.Err() != nil {
			stop(i, "cancelled")
			return
		}
		if q.update(e, i, "applying") != nil {
			stop(i, "failed")
			return
		}
		outcome := writeStep(step)
		if q.record(e, i, outcome.Forward, outcome.Accepted) != nil {
			q.finish(e, "unconfirmed", "")
			return
		}
		if outcome.Forward != "verifying" {
			stop(i, outcome.Forward)
			return
		}
		if result := q.verify(ctx, step, outcome.Accepted); result != changes.Ready {
			if q.update(e, i, string(result)) == nil && changes.AutomaticRecovery(string(result)) && ctx.Err() == nil {
				q.finish(e, q.rollback(ctx, e, e.plan.Created, nil), "")
			} else {
				q.finish(e, "unconfirmed", "")
			}
			return
		}
		if q.update(e, i, "applied") != nil {
			stop(i, "unconfirmed")
			return
		}
	}
	q.finish(e, "applied", "")
}
