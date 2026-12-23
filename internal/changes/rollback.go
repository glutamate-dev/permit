package changes

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

func RollbackState(state string) bool {
	switch state {
	case "rolling_back", "rolled_back", "count_restored", "irreversible", "rollback_blocked", "rollback_denied", "rollback_unconfirmed",
		"checking_restore", "restore_failed", "restore_drift", "restore_unknown", "restore_timeout":
		return true
	}
	return false
}

func RecoverableState(state string) bool {
	return slices.Contains([]string{"applied", "partial", "unconfirmed", "interrupted", "rolled_back"}, state)
}

func (x Preview) RecoveryText() string {
	s, ok := x.Inverse()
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

func (p Plan) RenderRecovery(out *strings.Builder) {
	fmt.Fprintln(out, "\nAutomatic rollback included in this approval")
	fmt.Fprintln(out, "A rejected write or stale target triggers recovery of earlier verified changes.")
	fmt.Fprintln(out, "If a provider reports a failed rollout, recheck it and include it first in recovery.")
	for i := len(p.Steps) - 1; i >= 0; i-- {
		x := p.Steps[i]
		fmt.Fprintf(out, "   #%d %s · %s\n", i+1, x.Spec.Target(), x.RecoveryText())
	}
	fmt.Fprintln(out, "Restore only matching targets in reverse order. Stop all writes on a timeout or unknown outcome.")
	fmt.Fprintln(out, "Restarts and external effects cannot be undone. Check application health separately.")
	fmt.Fprintf(out, "For manual review use permit changes rollback %s. Private recovery data is retained with history for up to 30 days.\n", p.ID)
}

// A manual review binds each eligible target to a fresh inspection. Missing
// keys are deliberately excluded and cannot become eligible after confirmation.
type RollbackReview map[int]string
