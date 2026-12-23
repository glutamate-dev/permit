package main

import (
	"context"
	"time"
)

// This bounds observation of a specific accepted write. It never grants
// permission, expires a review, retries a write, or proves rollout failure.
// Leave room for Kubernetes to report a default 600s progress deadline.
const readinessTimeout = 12 * time.Minute
const readinessInterval = 5 * time.Second

type workloadState string

const (
	ready         workloadState = "ready"
	progressing   workloadState = "progressing"
	rolloutFailed workloadState = "rollout_failed"
	checkDrift    workloadState = "verify_drift"
	checkUnknown  workloadState = "verify_unknown"
	checkTimeout  workloadState = "verify_timeout"
)

// Never treat a successful write response as a readiness observation.
// Only a matching live deployment can report an actionable failure.
func (q *changeQueue) verify(ctx context.Context, step inspectedChange) workloadState {
	if !step.executable() || !kubeDigest.MatchString(step.accepted()) {
		return checkUnknown
	}
	timeout, interval := q.timeout, q.interval
	if timeout <= 0 {
		timeout = readinessTimeout
	}
	if interval <= 0 {
		interval = readinessInterval
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for ctx.Err() == nil {
		state := step.observe(ctx)
		if ctx.Err() != nil {
			break
		}
		switch state {
		case ready, rolloutFailed, checkDrift, checkUnknown:
			return state
		case progressing:
			select {
			case <-ctx.Done():
			case <-time.After(interval):
			}
		default:
			return checkUnknown
		}
	}
	if ctx.Err() == context.DeadlineExceeded {
		return checkTimeout
	}
	return checkUnknown
}

func recoveryCheckState(state workloadState) string {
	switch state {
	case rolloutFailed:
		return "restore_failed"
	case checkDrift:
		return "restore_drift"
	case checkTimeout:
		return "restore_timeout"
	default:
		return "restore_unknown"
	}
}
