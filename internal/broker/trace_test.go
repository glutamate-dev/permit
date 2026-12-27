package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
)

func TestMixedChangeTrace(t *testing.T) {
	f := newChangeFixture(t)
	q := f.q
	original := q.inspect
	inspections := 0
	q.inspect = func(s changes.Spec, created time.Time) (changes.Prepared, error) {
		inspections++
		return original(s, created)
	}
	before, err := q.j.File.Stat()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := q.handle([]string{"rules"}, q.j)
	var rules policy.Snapshot
	if err != nil || json.Unmarshal(raw, &rules) != nil || !rules.Valid() {
		t.Fatal("rules", err)
	}
	row, err := q.handle([]string{"explain", "changes", "propose", mixedChange}, q.j)
	var explain access.Explanation
	if err != nil || json.Unmarshal(row, &explain) != nil || !explain.ValidReply("changes propose") || explain.Effect != policy.Review || explain.PolicyDigest != rules.Digest() {
		t.Fatal(err, string(row))
	}
	if after, err := q.j.File.Stat(); err != nil || after.Size() != before.Size() || inspections != 0 || len(q.entries) != 0 {
		t.Fatal("preview inspected or queued work", err)
	}
	receipt := f.request(t, "propose", mixedChange)
	if receipt.State != "pending" || len(f.writes) != 0 || inspections != 3 {
		t.Fatal(receipt, f.writes, inspections)
	}
	p, err := pendingReview(q.home, receipt.ID)
	if err != nil || p.AccessDigest != rules.Digest() || receipt.Request != p.Request || receipt.Digest != changes.Digest(p) || !slices.Equal(p.Strategies, explain.Strategies) {
		t.Fatal(err, receipt)
	}
	review := decideForTest(t, q, receipt.ID, "approve")
	for _, part := range []string{receipt.Request, receipt.Digest, rules.Digest(), "kube.deployment v1", "ecs.restore v1"} {
		if !strings.Contains(review, part) {
			t.Fatal("missing review link", part)
		}
	}
	q.poll(context.Background())
	report, err := audit.RequestActivity(q.home, time.Time{}, receipt.Request)
	if err != nil || len(report.Sessions) != 1 {
		t.Fatal(report, err)
	}
	s := report.Sessions[0]
	if s.Effective.Digest != rules.Digest() || len(s.Events) == 0 || !reflect.DeepEqual(s.Events[0].Decision, &explain.Decision) || s.Writes != 3 || len(s.Changes) != 1 || s.Changes[0].State != "applied" {
		t.Fatal(s)
	}
	var states []string
	for _, ev := range s.Events {
		if ev.Request != receipt.Request {
			t.Fatal("foreign event")
		}
		if ev.Kind == "outcome" && (ev.Status != "submitted" || ev.ChangeID != receipt.ID || ev.ChangeRequest != receipt.Request) {
			t.Fatal(ev)
		}
		if c := ev.Change; c != nil {
			if c.Digest != receipt.Digest || c.ID != receipt.ID {
				t.Fatal(c)
			}
			if c.Step == 0 {
				states = append(states, c.State)
			}
			if c.State == "approved" && !slices.Equal(c.ConfirmedZero, p.ZeroTargets(nil)) {
				t.Fatal(c)
			}
		}
	}
	if !slices.Equal(states, []string{"pending", "approved", "applied"}) {
		t.Fatal(states, report.Text())
	}
	for _, part := range []string{"confirmed zero on apply for kube queue", "2 -> 0", receipt.Digest} {
		if !strings.Contains(report.Text(), part) {
			t.Fatal("missing recorded detail", part, report.Text())
		}
	}
	data, err := os.ReadFile(q.j.File.Name())
	if err != nil || bytes.Contains(data, []byte("replicas=")) || bytes.Contains(data, []byte("worker:6")) {
		t.Fatal("raw proposal or version leaked", err)
	}
}

func TestChangeFollowupLinks(t *testing.T) {
	f := newChangeFixture(t)
	first := f.request(t, "propose", mixedRelease)
	for _, r := range []changes.Receipt{f.request(t, "propose", mixedRelease), f.request(t, "status", first.ID)} {
		if r.ID != first.ID || r.Request != first.Request || r.Digest != first.Digest {
			t.Fatal(r)
		}
	}
	report, err := audit.ReadActivity(f.q.home, time.Time{}, true)
	if err != nil || len(report.Sessions) != 1 {
		t.Fatal(report, err)
	}
	var outcomes []string
	for _, ev := range report.Sessions[0].Events {
		if ev.Kind != "outcome" || ev.Request == first.Request {
			continue
		}
		outcomes = append(outcomes, ev.Status)
		if ev.ChangeRequest != first.Request || ev.ChangeID != first.ID {
			t.Fatal("lost original submission", ev)
		}
		view, err := audit.RequestActivity(f.q.home, time.Time{}, ev.Request)
		if err != nil || !strings.Contains(view.Text(), "original request "+first.Request) {
			t.Fatal(err, view.Text())
		}
	}
	if !slices.Equal(outcomes, []string{"existing", "ok"}) {
		t.Fatal(outcomes)
	}
}

func TestManualRecoveryLinkedToRequest(t *testing.T) {
	f := newChangeFixture(t)
	q := f.q
	r := f.request(t, "propose", mixedRelease)
	decideForTest(t, q, r.ID, "approve")
	q.poll(context.Background())
	if err := q.j.Close(false); err != nil {
		t.Fatal(err)
	}
	var review bytes.Buffer
	if err := manualRollback(q.home, r.ID, rollbackLine(r.ID), &review, f.factory); err != nil {
		t.Fatal(err, review.String())
	}
	report, err := audit.RequestActivity(q.home, time.Time{}, r.Request)
	if err != nil || len(report.Sessions) != 1 {
		t.Fatal(report, err)
	}
	s := report.Sessions[0]
	if s.Restores != 2 || len(s.Changes) != 1 || s.Changes[0].State != "rolled_back" {
		t.Fatal(report.Text())
	}
	var recovery string
	var restored []string
	for _, ev := range s.Events {
		c := ev.Change
		if c == nil || c.Manual == "" {
			continue
		}
		if c.Step == 0 && c.State == "rolling_back" {
			recovery = c.Manual
		}
		if ev.Request != r.Request || c.ID != r.ID || c.Digest != r.Digest || c.Manual != recovery {
			t.Fatal("lost original plan or fresh review", ev, c)
		}
		if c.State == "checking_restore" && c.Accepted != "" {
			restored = append(restored, c.Target)
		}
	}
	if recovery == r.Digest || !policy.DigestPattern.MatchString(recovery) || !slices.Equal(restored, []string{"ecs worker", "kube api"}) {
		t.Fatal(recovery, restored)
	}
	for _, part := range []string{"manual rollback", r.Request, r.Digest, recovery, "rolled_back"} {
		if !strings.Contains(report.Text(), part) || !strings.Contains(review.String(), part) {
			t.Fatal("missing review link", part)
		}
	}
}

func TestRevocationBlocksSessionRulesPreviewAndProposal(t *testing.T) {
	f := newChangeFixture(t)
	q := f.q
	pending := f.request(t, "propose", "kube api restart")
	path, err := settings.GrantFile(q.home, "kubectl", q.kube.Grant)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	raw, err := q.handle([]string{"rules"}, q.j)
	var rules policy.Snapshot
	if err != nil || json.Unmarshal(raw, &rules) != nil {
		t.Fatal(err)
	}
	if _, ok := rules.Lookup("changes.propose"); ok {
		t.Fatal("revoked proposals still listed")
	}
	raw, err = q.handle([]string{"explain", "changes", "propose", mixedChange}, q.j)
	var preview access.Explanation
	if err != nil || json.Unmarshal(raw, &preview) != nil || !preview.ValidReply("changes propose") || preview.Condition != "grant.changed" || preview.Effect != policy.Deny {
		t.Fatal(string(raw), err)
	}
	if _, err = q.handle([]string{"changes", "propose", mixedChange}, q.j); !errors.Is(err, policy.ErrDenied) || len(q.entries) != 1 {
		t.Fatal(err)
	}
	if got := f.request(t, "status", pending.ID); got.ID != pending.ID {
		t.Fatal(got)
	}
}

func TestRecoveryRequiresUnbrokenDecisionAndOperationEvidence(t *testing.T) {
	for _, damage := range []string{
		"duplicate decision", "missing operation", "missing inspection pair", "wrong inspection",
		"different strategy", "wrong submission", "missing submission", "partial line",
	} {
		t.Run(damage, func(t *testing.T) {
			f := newChangeFixture(t)
			q := f.q
			r := f.request(t, "propose", mixedRelease)
			decideForTest(t, q, r.ID, "approve")
			q.poll(context.Background())
			if err := q.j.Close(false); err != nil {
				t.Fatal(err)
			}
			path := q.j.File.Name()
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var events []audit.Event
			if err := audit.Walk(bytes.NewReader(raw), func(e audit.Event) error {
				events = append(events, e)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			var changed bytes.Buffer
			enc := json.NewEncoder(&changed)
			for _, e := range events {
				switch damage {
				case "duplicate decision":
					if e.Decision != nil {
						if err := enc.Encode(e); err != nil {
							t.Fatal(err)
						}
					}
				case "missing operation":
					if e.Kind == "operation" && e.Call == 1 {
						continue
					}
				case "missing inspection pair":
					if e.Call == 2 {
						continue
					}
				case "wrong inspection":
					if e.Call == 2 {
						e.Operation = "kube inspect"
					}
				case "missing submission":
					if e.Status == "submitted" {
						continue
					}
				case "different strategy":
					if e.Decision != nil && len(e.Decision.Strategies) > 0 {
						e.Decision.Strategies = e.Decision.Strategies[1:]
					}
				case "wrong submission":
					if e.Status == "submitted" {
						e.ChangeID = "cs-" + strings.Repeat("x", 16)
					}
				}
				if err := enc.Encode(e); err != nil {
					t.Fatal(err)
				}
			}
			if damage == "partial line" {
				changed.Truncate(changed.Len() - 1)
			}
			if bytes.Equal(raw, changed.Bytes()) {
				t.Fatal("fixture did not alter the evidence")
			}
			if err := os.WriteFile(path, changed.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			err = manualRollback(q.home, r.ID, rollbackLine(r.ID), io.Discard, f.factory)
			if !errors.Is(err, errRecovery) || len(f.restored) != 0 {
				t.Fatal("recovered from broken evidence", err, f.restored)
			}
		})
	}
}
