package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
)

// Keep the operation, target and digest for audit. Exclude image references,
// credentials, task configuration and reviewer feedback from the journal.
type changeAudit struct {
	ID       string `json:"id"`
	Digest   string `json:"digest"`
	Step     int    `json:"step,omitempty"`
	Target   string `json:"target,omitempty"`
	Action   string `json:"action,omitempty"`
	State    string `json:"state"`
	Accepted string `json:"accepted,omitempty"` // fingerprint of the provider's response
	Manual   string `json:"manual,omitempty"`   // digest of a fresh host review
}

func changeGuidance(state string) string {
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
		return "A target or its permissions changed or could not be verified. Recheck live state before a new proposal."
	case "cancelled", "expired", "failed":
		return "Execution stopped before any confirmed writes. Check the session and proposal before proceeding."
	case "partial", "unconfirmed", "interrupted":
		return "Check every target's live state. Do not retry. The operator can review recovery with permit changes rollback ID."
	case "applied":
		return "Configuration and workload readiness checks passed. Check application health separately."
	}
	return ""
}

// Skip ordinary sessions and unrelated timelines before allocating events.
// The matching journal still goes through the normal validation in summarize.
func containsChange(f *os.File, id string) bool {
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 2048), 4096)
	var start event
	if !scanner.Scan() || json.Unmarshal(scanner.Bytes(), &start) != nil || start.Session == nil || start.Session.Provider != "changes" {
		return false
	}
	for scanner.Scan() {
		if bytes.Contains(scanner.Bytes(), []byte(id)) {
			_, err := f.Seek(0, io.SeekStart)
			return err == nil
		}
	}
	return false
}

// Read the trusted session journal so the operator can still inspect an
// outcome after the broker exits and its transient review file disappears.
func changeStatus(w io.Writer, home, id string) error {
	if !changeID.MatchString(id) {
		return usageError(changeUsage)
	}
	r, err := matchingActivity(home, time.Time{}, true, id)
	if err != nil {
		return err
	}
	for _, s := range r.Sessions {
		if s.Provider != "changes" {
			continue
		}
		var out strings.Builder
		state := ""
		verified, restored := false, false
		for _, a := range s.Actions {
			if a.Action == id || strings.HasPrefix(a.Action, id+" #") {
				if a.Action == id {
					state = a.Result
				}
				verified = verified || a.Result == "verifying"
				restored = restored || a.Result == "checking_restore"
				fmt.Fprintf(&out, "%s  %-12s%s\n", a.At.UTC().Format(time.RFC3339), a.Result, strings.TrimPrefix(a.Action, id))
			}
		}
		if out.Len() > 0 {
			guidance := changeGuidance(state)
			if state == "applied" && !verified || state == "rolled_back" && !restored {
				guidance = "This older record confirms API acceptance only. Verify workload readiness and application health separately."
			}
			_, err = fmt.Fprintf(w, "Change set %s · %s\nSession %s · %s · %s\n%s%s\n", id, state, s.Project, s.Agent, s.State, out.String(), guidance)
			return err
		}
	}
	return errors.New("No recorded change set with that ID")
}

func (s changeSpec) action() string {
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

func (a changeAudit) valid() bool {
	if !changeID.MatchString(a.ID) || !kubeDigest.MatchString(a.Digest) ||
		a.State == "verifying" && a.Accepted == "" ||
		a.Accepted != "" && (a.Step == 0 || a.State != "applied" && a.State != "verifying" || !kubeDigest.MatchString(a.Accepted)) ||
		a.Manual != "" && (!kubeDigest.MatchString(a.Manual) || !rollbackState(a.State) && a.State != "partial") {
		return false
	}
	if a.Step == 0 {
		return a.Target == "" && a.Action == "" && slices.Contains([]string{"pending", "approved", "rejected", "revise", "stale", "expired", "cancelled", "failed", "partial", "applied", "unconfirmed", "rolling_back", "rolled_back", "denied", "blocked"}, a.State)
	}
	platform, name, _ := strings.Cut(a.Target, " ")
	return a.Step > 0 && a.Step <= maxChangeSteps && (platform == "kube" && kubeName(name) || platform == "ecs" && simpleID.MatchString(name)) &&
		slices.Contains([]string{"scale", "restart", "deploy", "scale+deploy", "scale+restart"}, a.Action) &&
		(rollbackState(a.State) || slices.Contains([]string{"waiting", "skipped", "applying", "unconfirmed", "applied", "stale", "denied", "blocked", "verifying", "rollout_failed", "verify_timeout", "verify_drift", "verify_unknown"}, a.State))
}

func (a changeAudit) label() string {
	if a.Step == 0 {
		return a.ID
	}
	return fmt.Sprintf("%s #%d %s %s", a.ID, a.Step, a.Target, a.Action)
}

// Deliver one short update with the agent's next broker response without
// inserting text into its prompt or modifying JSON on stdout.
type changeNotice struct{ ID, State string }

// Read only new events. The manual recovery process appends to the same
// journal, so its result supersedes any undelivered forward outcome.
func (j *journal) takeNotices(args []string) []changeNotice {
	if j == nil || !j.notify {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	st, err := j.file.Stat()
	if err != nil || st.Size() <= j.noticeOffset {
		return nil
	}
	reader := io.NewSectionReader(j.file, j.noticeOffset, st.Size()-j.noticeOffset)
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 2048), 4096)
	notices := []changeNotice{}
	for scanner.Scan() {
		var ev event
		if json.Unmarshal(scanner.Bytes(), &ev) != nil {
			break
		}
		j.noticeOffset += int64(len(scanner.Bytes()) + 1)
		a := ev.Change
		if ev.Kind != "change" || a == nil || a.Step != 0 || !a.valid() {
			continue
		}
		if len(args) == 3 && args[0] == "changes" && args[1] == "status" && args[2] == a.ID {
			continue
		}
		notices = slices.DeleteFunc(notices, func(n changeNotice) bool { return n.ID == a.ID })
		if a.State != "pending" && a.State != "approved" {
			notices = append(notices, changeNotice{a.ID, a.State})
		}
	}
	return notices
}

func (n changeNotice) print(w io.Writer) {
	// Replies pass through the client-writable session directory. Render
	// only validated identifiers and known status strings.
	if changeID.MatchString(n.ID) && changeGuidance(n.State) != "" {
		fmt.Fprintf(w, "Permit · change set %s · %s · check permit changes status %s\n", n.ID, n.State, n.ID)
	}
}
