package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

func rollbackState(state string) bool {
	switch state {
	case "rolling_back", "rolled_back", "count_restored", "irreversible", "rollback_blocked", "rollback_denied", "rollback_unconfirmed",
		"checking_restore", "restore_failed", "restore_drift", "restore_unknown", "restore_timeout":
		return true
	}
	return false
}

func recoverableState(state string) bool {
	return slices.Contains([]string{"applied", "partial", "unconfirmed", "interrupted", "rolled_back"}, state)
}

func (x changePreview) recoveryText() string {
	s, ok := x.inverse()
	if !ok {
		if x.Spec.Restart && x.Spec.Count == nil {
			return "Restart cannot be undone."
		}
		return "Manual intervention required. Previous count or version is outside the permitted range."
	}
	var fields []string
	if s.Count != nil {
		label := "replicas"
		if s.Platform == "ecs" {
			label = "desired tasks"
		}
		fields = append(fields, fmt.Sprintf("%s %d -> %d", label, *x.Spec.Count, *s.Count))
	}
	if s.Version != "" {
		label := "task definition"
		if s.Platform == "kube" {
			label = "image for " + s.Container
		}
		fields = append(fields, label+" "+strconv.QuoteToASCII(x.Spec.Version)+" -> "+strconv.QuoteToASCII(s.Version))
	}
	if x.Spec.Restart {
		fields = append(fields, "restart cannot be undone")
	}
	return strings.Join(fields, ", ")
}

func (p changePlan) renderRecovery(out *strings.Builder) {
	fmt.Fprintln(out, "\nAutomatic rollback included in this approval")
	fmt.Fprintln(out, "A rejected write or stale target triggers recovery of earlier verified changes.")
	fmt.Fprintln(out, "If a provider reports a failed rollout, recheck it and include it first in recovery.")
	for i := len(p.Steps) - 1; i >= 0; i-- {
		x := p.Steps[i]
		fmt.Fprintf(out, "   #%d %s · %s\n", i+1, x.Spec.target(), x.recoveryText())
	}
	fmt.Fprintln(out, "Restore only matching targets in reverse order. Stop all writes on a timeout or unknown outcome.")
	fmt.Fprintln(out, "Restarts and external effects cannot be undone. Check application health separately.")
	fmt.Fprintf(out, "For manual review use permit changes rollback %s. Private recovery data is retained with history for up to 30 days.\n", p.ID)
}

// A manual review binds each eligible target to a fresh inspection. Missing
// keys are deliberately excluded and cannot become eligible after confirmation.
type rollbackReview map[int]string

func (e *queuedChange) candidate(i int, manual bool) bool {
	r := e.receipt.Results[i]
	if r.Rollback == "rolled_back" || r.Rollback == "count_restored" {
		return false
	}
	return r.State == "applied" || r.State == "rollout_failed" || manual && slices.Contains([]string{"applying", "unconfirmed", "verifying", "verify_unknown", "verify_drift", "verify_timeout"}, r.State)
}

func (e *queuedChange) guard(i int) restoration {
	return restoration{original: e.plan.Steps[i], accepted: e.accepted[i]}
}

// Restore independent targets in reverse application order. A lost reply
// stops the loop immediately, including when the lost reply was to a restore.
func (q *changeQueue) rollback(ctx context.Context, e *queuedChange, created time.Time, reviewed rollbackReview) string {
	manual := reviewed != nil
	if q.update(e, -1, "rolling_back") != nil {
		return "partial"
	}
	outcome := "rolled_back"
	for i := len(e.plan.Steps) - 1; i >= 0; i-- {
		if !e.candidate(i, manual) {
			if e.receipt.Results[i].Rollback == "count_restored" {
				outcome = "partial"
			}
			continue
		}
		if ctx.Err() != nil {
			return "partial"
		}
		r := e.guard(i)
		r.requireFailure = !manual && e.receipt.Results[i].State == "rollout_failed"
		if _, ok := r.original.inverse(); !ok {
			if q.update(e, i, "irreversible") != nil {
				return "partial"
			}
			outcome = "partial"
			continue
		}
		if manual && reviewed[i] == "" || !manual && r.accepted == "" {
			if q.update(e, i, "rollback_blocked") != nil {
				return "partial"
			}
			outcome = "partial"
			continue
		}
		step, err := q.restore(r, created)
		if err != nil || !step.executable() || manual && changeDigest(step.preview) != reviewed[i] {
			if q.update(e, i, "rollback_blocked") != nil {
				return "partial"
			}
			if r.requireFailure {
				return "partial"
			}
			outcome = "partial"
			continue
		}
		if ctx.Err() != nil || q.update(e, i, "rolling_back") != nil {
			return "partial"
		}
		err = step.apply()
		state := "rolled_back"
		switch {
		case errors.Is(err, errDrift), errors.Is(err, errChangeState):
			state = "rollback_blocked"
		case errors.Is(err, errWriteRejected):
			state = "rollback_denied"
		case err != nil:
			state = "rollback_unconfirmed"
		default:
			if q.update(e, i, "checking_restore") != nil {
				return "partial"
			}
			if result := q.verify(ctx, step); result != ready {
				q.update(e, i, recoveryCheckState(result))
				return "partial"
			}
			if r.original.Spec.Restart {
				state = "count_restored"
			}
		}
		if q.update(e, i, state) != nil || state == "rollback_unconfirmed" || r.requireFailure && state == "rollback_blocked" {
			return "partial"
		}
		if state != "rolled_back" {
			outcome = "partial"
		}
	}
	return outcome
}
