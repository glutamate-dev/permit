package changes

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/kube"
	"github.com/glutamate-dev/permit/internal/policy"
)

// Keep the operation, target and digest for audit. Exclude image references,
// credentials, task configuration and reviewer feedback from the journal.
type Event struct {
	ConfirmedZero []Confirmation `json:"confirmedZero,omitempty"`
	Scale         *Scale         `json:"scale,omitempty"`
	Zero          string         `json:"zeroConfirmation,omitempty"`
	ID            string         `json:"id"`
	Digest        string         `json:"digest"`
	Step          int            `json:"step,omitempty"`
	Target        string         `json:"target,omitempty"`
	Action        string         `json:"action,omitempty"`
	State         string         `json:"state"`
	Accepted      string         `json:"accepted,omitempty"` // fingerprint of the provider's response
	Manual        string         `json:"manual,omitempty"`   // digest of a fresh host review
}

func Guidance(state string) string {
	switch state {
	case "pending":
		return "Waiting for host review. Keep the session open and continue independent work."
	case "approved":
		return "Approval received. Permit checks each target and waits for readiness before proceeding."
	case "rolling_back":
		return "Restoring previously accepted changes. Wait for the individual outcomes."
	case "rolled_back":
		return "Recovery checks passed. Check application health separately. Do not retry the original request."
	case "denied":
		return "The provider rejected the write. Stop this request."
	case "blocked":
		return "Permit could not recheck the target. Verify access and state."
	case "rejected":
		return "Declined. Stop this request."
	case "revise":
		return "Review the operator's feedback before proposing a revised set."
	case "stale":
		return "A target or its permissions changed. Recheck live state before a new proposal."
	case "cancelled", "failed":
		return "Execution stopped before any confirmed writes. Check the session and proposal before proceeding."
	case "partial", "unconfirmed", "interrupted":
		return "Check every target's live state. Do not retry. The operator can review recovery with permit changes rollback ID."
	case "applied":
		return "Configuration and workload readiness checks passed. Check application health separately."
	}
	return ""
}

func (s Spec) Action() string {
	var actions []string
	if s.Count != nil {
		actions = append(actions, "scale")
	}
	if s.Restart {
		actions = append(actions, "restart")
	}
	if s.Version != "" {
		actions = append(actions, "deploy")
	}
	return strings.Join(actions, "+")
}

func validTarget(target string) bool {
	platform, name, _ := strings.Cut(target, " ")
	return platform == "kube" && kube.ValidName(name) || platform == "ecs" && aws.SimpleID.MatchString(name)
}

func validConfirmations(items []Confirmation) bool {
	if len(items) > MaxSteps {
		return false
	}
	seen := map[string]bool{}
	for _, x := range items {
		if !validTarget(x.Target) || seen[x.Target] || x.Direction != "apply" && x.Direction != "rollback" {
			return false
		}
		seen[x.Target] = true
	}
	return true
}

func (a Event) Valid() bool {
	if !IDPattern.MatchString(a.ID) || !policy.DigestPattern.MatchString(a.Digest) {
		return false
	}
	if a.Manual != "" && (!policy.DigestPattern.MatchString(a.Manual) || !RollbackState(a.State) && a.State != "partial") {
		return false
	}
	if a.Step == 0 {
		return a.validGroup()
	}
	if a.Step < 1 || a.Step > MaxSteps || !validTarget(a.Target) || len(a.ConfirmedZero) > 0 {
		return false
	}
	if !slices.Contains([]string{"scale", "restart", "deploy", "scale+deploy", "scale+restart"}, a.Action) || !a.validScale() {
		return false
	}
	switch a.State {
	case "verifying", "applied", "checking_restore":
		return policy.DigestPattern.MatchString(a.Accepted)
	case "waiting", "skipped", "applying", "unconfirmed", "stale", "denied", "blocked",
		"rollout_failed", "verify_timeout", "verify_drift", "verify_unknown":
		return a.Accepted == ""
	default:
		return a.Accepted == "" && RollbackState(a.State)
	}
}

func (a Event) validGroup() bool {
	if a.Target != "" || a.Action != "" || a.Accepted != "" || a.Scale != nil || a.Zero != "" {
		return false
	}
	if len(a.ConfirmedZero) > 0 {
		manualReview := a.State == "rolling_back" && a.Manual != ""
		if a.State != "approved" && !manualReview || !validConfirmations(a.ConfirmedZero) {
			return false
		}
	}
	switch a.State {
	case "pending", "approved", "rejected", "revise", "stale", "cancelled", "failed", "partial",
		"applied", "unconfirmed", "rolling_back", "rolled_back", "denied", "blocked":
		return true
	}
	return false
}

// Only the first record for a target carries counts. Subsequent records
// carry its confirmation direction, which Progress checks against that record.
func (a Event) validScale() bool {
	if !strings.HasPrefix(a.Action, "scale") {
		return a.Scale == nil && a.Zero == ""
	}
	if a.Zero != "" && a.Zero != "apply" && a.Zero != "rollback" {
		return false
	}
	if a.State != "waiting" {
		return a.Scale == nil
	}
	s := a.Scale
	if s == nil || s.Before < 0 || s.After < 0 || s.After > maxCount {
		return false
	}
	if (s.After == 0) != (a.Zero == "apply") || a.Zero == "rollback" && s.Before != 0 {
		return false
	}
	// A combined deployment may have an irreversible prior version.
	return s.Before != 0 || s.After == 0 || a.Zero == "rollback" || a.Action == "scale+deploy"
}

func (a Event) StateLabel() string {
	if a.Step == 0 && a.State == "rolling_back" && a.Manual != "" {
		return "manual rollback"
	}
	return a.State
}

// Detail describes the review identity, quantities and separate confirmations.
// It never includes task configuration, images or operator feedback.
func (a Event) Detail() string {
	var out strings.Builder
	if a.Scale != nil {
		fmt.Fprintf(&out, " · %d -> %d", a.Scale.Before, a.Scale.After)
	}
	if a.State == "waiting" && a.Zero != "" {
		fmt.Fprintf(&out, " · confirm zero on %s", a.Zero)
	}
	for _, item := range a.ConfirmedZero {
		fmt.Fprintf(&out, " · confirmed zero on %s for %s", item.Direction, item.Target)
	}
	if a.Step == 0 && a.State == "rolling_back" && a.Manual != "" {
		fmt.Fprintf(&out, "\n    Recovery SHA-256  %s", a.Manual)
	}
	return out.String()
}

func (a Event) Label() string {
	if a.Step == 0 {
		return a.ID
	}
	return fmt.Sprintf("%s #%d %s %s", a.ID, a.Step, a.Target, a.Action)
}

// Deliver one short update with the agent's next broker response without
// inserting text into its prompt or modifying JSON on stdout.
type Notice struct{ ID, State string }

func (n Notice) Print(w io.Writer) {
	// Replies pass through the client-writable session directory. Render
	// only validated identifiers and known status strings.
	if IDPattern.MatchString(n.ID) && Guidance(n.State) != "" {
		fmt.Fprintf(w, "Permit · change set %s · %s · check permit changes status %s\n", n.ID, n.State, n.ID)
	}
}
