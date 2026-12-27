package audit

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"syscall"

	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/policy"
)

type pendingRequest struct {
	action string
	calls  int
	open   string
}

func (p pendingRequest) acceptsOutcome(e Event) bool {
	if p.open != "" {
		return false
	}
	switch {
	case e.Status == "submitted" || e.Status == "existing":
		return p.action == "changes propose"
	case e.ChangeID != "":
		return p.action == "changes status"
	case e.Git != nil || e.Status == "unchanged":
		return strings.HasPrefix(p.action, "git push ")
	case e.Status == "ok":
		return p.action != "changes propose" && p.action != "changes status" && !strings.HasPrefix(p.action, "git push ")
	}
	return true
}

// Join by host-generated IDs. A read may complete while another request
// waits for an approval or a readiness check.
func summarize(f *os.File, timeline bool, request, change string) (SessionSummary, bool, error) {
	s := SessionSummary{State: "interrupted", Actions: []ActionCount{}}
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
	active := errors.Is(err, syscall.EWOULDBLOCK)
	if err != nil && !active {
		return s, false, err
	}
	if active {
		s.State = "active"
	}
	pending := map[string]*pendingRequest{}
	seen := map[string]bool{}
	s.progress = map[string]changes.Progress{}
	s.proposals = map[string]*proposalTrace{}
	ended, matched := false, request == "" && change == ""
	err = Walk(f, func(e Event) error {
		if s.Start.IsZero() {
			if e.Kind != "start" {
				return ErrHistory
			}
			s.Start, s.Last = e.At, e.At
			s.SessionInfo = *e.Session
			s.current = s.Effective
			return nil
		}
		if ended && (e.Change == nil || e.Change.Manual == "") {
			return ErrHistory
		}
		if e.Kind == "end" || e.Kind == "error" {
			ended = true
			s.State = "closed"
			if e.Kind == "error" {
				s.State = "error"
			}
			s.Last = e.At
			return nil
		}
		if e.Access != nil {
			s.current = e.Access
			if matched && timeline && request == "" && change == "" {
				s.Events = append(s.Events, e)
			}
			return nil
		}
		if e.Decision != nil && !s.current.matches(*e.Decision) {
			return ErrHistory
		}
		if err := s.linkProposal(e); err != nil {
			return err
		}
		if request != "" && e.Request != request || change != "" && (e.Change == nil || e.Change.ID != change) {
			return nil
		}
		matched = true
		s.Last = e.At
		if timeline {
			s.Events = append(s.Events, e)
		}
		if e.Change != nil {
			return s.change(e.Request, *e.Change, timeline)
		}
		id := e.Request
		if e.Decision != nil {
			if seen[id] {
				return ErrHistory
			}
			seen[id] = true
			d := e.Decision
			if d.Effect == policy.Allow || d.Effect == policy.Review {
				pending[id] = &pendingRequest{action: d.Action}
			} else {
				if d.Effect == policy.Invalid {
					s.Invalid++
				} else {
					s.Blocked++
				}
				s.add(d.Action, d.Code, timeline)
			}
			return nil
		}
		p := pending[id]
		if p == nil {
			return ErrHistory
		}
		switch e.Kind {
		case "operation":
			if p.open != "" || e.Call != p.calls+1 {
				return ErrHistory
			}
			p.calls, p.open = e.Call, e.Operation
		case "result":
			if e.Call != p.calls || p.open != e.Operation {
				return ErrHistory
			}
			p.open = ""
		case "requested":
			if p.action == "git push" && len(e.Resources) == 1 {
				p.action += " " + e.Resources[0].Name
			}
		case "returned":
		case "outcome":
			if !p.acceptsOutcome(e) {
				return ErrHistory
			}
			if e.Status == "ok" {
				if e.Git != nil && e.Git.Commit != "" {
					s.Writes++
					p.action += fmt.Sprintf(" · %s · %s", e.Git.Commit[:12], Quantity(e.Git.Commits, "new commit"))
				} else if !strings.HasPrefix(p.action, "changes ") {
					s.Reads++
				}
				if e.Partial {
					s.Partial++
				}
				s.Services += e.Services
			} else if e.Status == "failed" {
				s.Failed++
			}
			s.add(p.action, e.Status, timeline)
			delete(pending, id)
		default:
			return ErrHistory
		}
		return nil
	})
	if s.Start.IsZero() {
		return s, false, ErrHistory
	}
	if err != nil {
		s.State = "incomplete"
	}
	for _, id := range sortedKeys(s.progress) {
		p := s.progress[id]
		if !active {
			final := p.Interrupted()
			if p.Receipt.State != final.Receipt.State {
				s.add(id, final.Receipt.State, timeline)
			}
			for i, r := range final.Receipt.Results {
				old := p.Receipt.Results[i]
				if old.State != r.State {
					s.add(id+" "+r.Target, r.State, timeline)
				}
				if old.Rollback != r.Rollback {
					s.add(id+" "+r.Target, r.Rollback, timeline)
				}
			}
			p = final
			s.progress[id] = p
		}
		s.Changes = append(s.Changes, p.Receipt)
	}
	for _, id := range sortedKeys(pending) {
		result := "unconfirmed"
		if active {
			result = "pending"
		}
		s.add(pending[id].action, result, timeline)
		s.Incomplete = append(s.Incomplete, id)
	}
	return s, matched, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func (s *SessionSummary) change(request string, a changes.Event, timeline bool) error {
	progress, err := s.progress[a.ID].Advance(request, a)
	if err != nil {
		return err
	}
	s.progress[a.ID] = progress
	if a.State == "verifying" || a.State == "checking_restore" {
		s.Writes++
	}
	if a.State == "checking_restore" {
		s.Restores++
	}
	s.add(a.Label(), a.StateLabel(), timeline)
	return nil
}

func (e Event) text() string {
	var out strings.Builder
	if e.Access != nil {
		fmt.Fprintf(&out, "  %s  access changed · %s · policy %s", e.At.UTC().Format("15:04:05"), Quantity(len(e.Access.Rules), "rule"), e.Access.Digest)
		return out.String()
	}
	fmt.Fprintf(&out, "  %s  %s  ", e.At.UTC().Format("15:04:05"), e.Request)
	switch e.Kind {
	case "decision":
		d := e.Decision
		fmt.Fprintf(&out, "%s %s · %s v%d · %s · %s · %s", d.Effect, d.Action, d.ID, d.Revision, d.Source, d.Condition, d.Next)
		if d.Reason != "" {
			fmt.Fprintf(&out, "\n    %s", d.Reason)
		}
		if len(d.Requires) > 0 {
			fmt.Fprintf(&out, "\n    Requires · %s", strings.Join(d.Requires, ", "))
		}
		for _, ref := range d.Strategies {
			fmt.Fprintf(&out, " · %s v%d", ref.ID, ref.Revision)
		}
	case "operation", "result":
		fmt.Fprintf(&out, "#%d %s · %s", e.Call, e.Operation, e.Kind)
		if e.Status != "" {
			fmt.Fprintf(&out, " %s", e.Status)
		}
		for _, r := range e.Resources {
			fmt.Fprintf(&out, " · %s %s", r.Kind, r.Name)
		}
	case "change":
		fmt.Fprintf(&out, "%s · %s%s", e.Change.Label(), e.Change.StateLabel(), e.Change.Detail())
	case "requested", "returned":
		out.WriteString(e.Kind)
		for _, r := range e.Resources {
			fmt.Fprintf(&out, " · %s %s", r.Kind, r.Name)
		}
	case "outcome":
		fmt.Fprintf(&out, "outcome %s", e.Status)
		if e.Partial {
			out.WriteString(" · partial")
		}
		if e.ChangeID != "" {
			fmt.Fprintf(&out, " · %s", e.ChangeID)
			if e.ChangeRequest != e.Request {
				fmt.Fprintf(&out, " · original request %s", e.ChangeRequest)
			}
		}
		if e.Git != nil {
			fmt.Fprintf(&out, " · %s %s", e.Git.Branch, e.Git.Commit)
		}
	}
	return out.String()
}
