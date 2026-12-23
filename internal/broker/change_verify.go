package broker

import (
	"context"
	"time"

	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/policy"
)

// Never treat a successful write response as a readiness observation.
// Only a matching live deployment can report an actionable failure.
func (q *changeQueue) verify(ctx context.Context, step changes.Prepared, accepted string) changes.WorkloadState {
	if !step.Executable() || !policy.DigestPattern.MatchString(accepted) || step.Accepted() != accepted {
		return changes.CheckUnknown
	}
	timeout, interval := q.timeout, q.interval
	if timeout <= 0 {
		timeout = changes.ReadinessTimeout
	}
	if interval <= 0 {
		interval = changes.ReadinessInterval
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for ctx.Err() == nil {
		state := step.Observe(ctx)
		if ctx.Err() != nil {
			break
		}
		switch state {
		case changes.Ready, changes.RolloutFailed, changes.CheckDrift, changes.CheckUnknown:
			return state
		case changes.Progressing:
			select {
			case <-ctx.Done():
			case <-time.After(interval):
			}
		default:
			return changes.CheckUnknown
		}
	}
	if ctx.Err() == context.DeadlineExceeded {
		return changes.CheckTimeout
	}
	return changes.CheckUnknown
}
