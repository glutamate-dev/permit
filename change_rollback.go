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
	case "rolling_back", "rolled_back", "count_restored", "irreversible", "rollback_blocked", "rollback_denied", "rollback_unconfirmed":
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
	if len(p.Steps) > 1 {
		fmt.Fprintln(out, "\nAutomatic rollback included in this approval")
		fmt.Fprintln(out, "On a rejected write or stale target, restore earlier confirmed changes in reverse order.")
		for i := len(p.Steps) - 2; i >= 0; i-- {
			x := p.Steps[i]
			fmt.Fprintf(out, "   #%d %s · %s\n", i+1, x.Spec.target(), x.recoveryText())
		}
		fmt.Fprintln(out, "Skip unsafe restores. Stop all writes on a timeout or unknown outcome.")
	} else {
		fmt.Fprintln(out, "\nSingle target. There are no earlier writes to restore automatically.")
	}
	fmt.Fprintln(out, "No rollback on later health failures. Restarts and external effects cannot be undone.")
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
	return r.State == "applied" || manual && (r.State == "unconfirmed" || r.State == "applying")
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
		if ctx.Err() != nil || !time.Now().Before(created.Add(changeLifetime)) {
			return "partial"
		}
		r := e.guard(i)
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
		if err != nil || step.apply == nil || manual && changeDigest(step.preview) != reviewed[i] {
			if q.update(e, i, "rollback_blocked") != nil {
				return "partial"
			}
			outcome = "partial"
			continue
		}
		if ctx.Err() != nil || !time.Now().Before(created.Add(changeLifetime)) || q.update(e, i, "rolling_back") != nil {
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
		case r.original.Spec.Restart:
			state = "count_restored"
		}
		if q.update(e, i, state) != nil || state == "rollback_unconfirmed" {
			return "partial"
		}
		if state != "rolled_back" {
			outcome = "partial"
		}
	}
	return outcome
}
