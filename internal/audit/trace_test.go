package audit

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/policy"
)

func archivedJournal(t *testing.T) (string, *Journal, policy.Decision) {
	t.Helper()
	home := t.TempDir()
	rule := policy.Rule{Ref: policy.Builtin("old.read", 7), Action: "old read", Capability: "old.read", Effect: policy.Allow, Example: "read", Blocked: "write"}
	s := policy.Effective(policy.Scope{Source: "session", Preset: "retired"}, rule)
	j, err := OpenSession(home, "/tmp/example", SessionInfo{Agent: "sh", Provider: "session", Effective: Evidence(s)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { j.File.Close() })
	return home, j, s.Resolve(rule.ID, rule.Action, "Allowed by an earlier release", nil)
}

func TestTraceReconstructsInterleavedCallsWithoutInstalledRules(t *testing.T) {
	home, j, d := archivedJournal(t)
	a, err := j.Begin(d, []policy.Resource{{Kind: "queue", Name: "jobs"}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := j.Begin(d, nil)
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("private output")
	if err = b.Call("service query", func() error { return failure }); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if err = b.Finish(Outcome{Status: Result(failure)}); err != nil {
		t.Fatal(err)
	}
	if err = a.Call("service list", func() error {
		// The operation must already be readable on disk when provider I/O starts.
		report, err := RequestActivity(home, time.Time{}, a.ID)
		if err != nil || len(report.Sessions) != 1 {
			t.Fatal(report, err)
		}
		s := report.Sessions[0]
		if s.State != "active" || len(s.Events) != 3 || s.Events[2].Kind != "operation" || !slices.Equal(s.Incomplete, []string{a.ID}) {
			t.Fatal(s)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var names []policy.Resource
	for i := range 1000 {
		names = append(names, policy.Resource{Kind: "workloads", Name: fmt.Sprintf("shop/%04d-%s", i, strings.Repeat("a", 200))})
	}
	if err = a.Finish(Outcome{Status: "ok", Returned: names, Partial: true}); err != nil {
		t.Fatal(err)
	}
	if err = j.Close(false); err != nil {
		t.Fatal(err)
	}
	report, err := RequestActivity(home, time.Time{}, a.ID)
	if err != nil || len(report.Sessions) != 1 {
		t.Fatal(report, err)
	}
	s := report.Sessions[0]
	if s.State != "closed" || s.Reads != 1 || s.Failed != 0 || s.Partial != 1 || len(s.Incomplete) != 0 || s.Effective.Rules[0] != d.Ref || s.Events[0].Decision.Ref != d.Ref {
		t.Fatal("mismatched archived rule or counts")
	}
	var got []policy.Resource
	for _, ev := range s.Events {
		if ev.Request != a.ID {
			t.Fatal("wrong request", ev.Request)
		}
		if ev.Kind == "returned" {
			got = append(got, ev.Resources...)
		}
	}
	if !slices.Equal(names, got) {
		t.Fatal("lost names", len(got))
	}
	raw, err := os.ReadFile(j.File.Name())
	if err != nil || bytes.Contains(raw, []byte("private output")) {
		t.Fatal(err)
	}
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if len(line) >= maxLine {
			t.Fatal("unreadable event")
		}
	}
	full, err := ReadActivity(home, time.Time{}, false)
	if err != nil || len(full.Sessions) != 1 || full.Sessions[0].Failed != 1 || full.Sessions[0].Reads != 1 || len(full.Sessions[0].Events) != 0 || strings.Contains(full.Text(), "jobs") {
		t.Fatal(full, err)
	}
}

func TestCrashAndDenialRemainDistinct(t *testing.T) {
	home, j, d := archivedJournal(t)
	blocked := policy.Decide(policy.Builtin("policy.unknown", 1), "unknown", "policy.unknown", "", policy.ErrDenied)
	if trace, err := j.Begin(blocked, []policy.Resource{{Kind: "hidden", Name: "private"}}); trace != nil || !errors.Is(err, policy.ErrDenied) {
		t.Fatal(trace, err)
	}
	pending, err := j.Begin(d, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = j.File.Close(); err != nil {
		t.Fatal(err)
	}
	report, err := ReadActivity(home, time.Time{}, true)
	if err != nil || len(report.Sessions) != 1 {
		t.Fatal(report, err)
	}
	s := report.Sessions[0]
	if s.State != "interrupted" || s.Reads != 0 || s.Blocked != 1 || !slices.Equal(s.Incomplete, []string{pending.ID}) || len(s.Events) != 2 || strings.Contains(report.Text(), "private") {
		t.Fatal(s)
	}
	if _, err = RequestActivity(home, time.Time{}, "../invalid"); !errors.Is(err, policy.ErrDenied) {
		t.Fatal(err)
	}
}

func TestTraceFailsClosedOnMalformedEvidence(t *testing.T) {
	_, j, d := archivedJournal(t)
	request, err := j.Begin(d, nil)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	if err = request.Call("service list", func() error { called = true; return nil }, policy.Resource{Kind: "field", Name: "line\nbreak"}); !errors.Is(err, ErrHistory) || called {
		t.Fatal(called, err)
	}
	if _, err = j.Begin(d, nil); !errors.Is(err, ErrHistory) {
		t.Fatal("writer accepted work after failure", err)
	}
	for _, bad := range []string{
		`{"schema":999,"at":"2026-01-01T00:00:00Z","kind":"end"}`,
		`{"schema":1,"at":"2026-01-01T00:00:00Z","kind":"end","arguments":["private"]}`,
		`{"schema":1,"at":"2026-01-01T00:00:00Z","kind":"end"}{}`,
		strings.Repeat("x", maxLine+1),
	} {
		if err := Walk(strings.NewReader(bad+"\n"), func(Event) error { t.Fatal("visited invalid event"); return nil }); err == nil {
			t.Fatal("accepted malformed history")
		}
	}
}

func TestDuplicateDecisionMakesHistoryIncomplete(t *testing.T) {
	home, j, d := archivedJournal(t)
	a, err := j.Begin(d, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = j.Append(Event{Kind: "decision", Request: a.ID, Decision: &d}); err != nil {
		t.Fatal(err)
	}
	if err = j.Close(false); err != nil {
		t.Fatal(err)
	}
	report, err := ReadActivity(home, time.Time{}, true)
	if err != nil || len(report.Sessions) != 1 || report.Sessions[0].State != "incomplete" {
		t.Fatal(report, err)
	}
}

func TestApprovalMustBelongToOpeningSnapshot(t *testing.T) {
	_, j, d := archivedJournal(t)
	for _, edit := range []func(*policy.Decision){
		func(d *policy.Decision) { d.PolicyDigest = strings.Repeat("0", 64) },
		func(d *policy.Decision) { d.Ref.Revision++ },
		func(d *policy.Decision) { d.Strategies = []policy.Ref{policy.Builtin("unapproved.rollout", 1)} },
	} {
		mismatch := d
		edit(&mismatch)
		if _, err := j.Begin(mismatch, nil); !errors.Is(err, ErrHistory) {
			t.Fatalf("authorized a decision outside session %+v", mismatch)
		}
	}
}

func TestOpeningEvidenceIsFrozen(t *testing.T) {
	rule := policy.Rule{Ref: policy.Builtin("old.read", 7), Action: "old read", Capability: "old.read", Effect: policy.Allow, Example: "read", Blocked: "write"}
	s := policy.Effective(policy.Scope{Source: "session"}, rule)
	s.Excluded = []string{"old.disabled"}
	e := Evidence(s)
	s.Excluded[0] = rule.ID
	j, err := OpenSession(t.TempDir(), "/tmp/repo", SessionInfo{Agent: "sh", Provider: "session", Effective: e})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close(false)
	e.Rules[0].Revision++
	e.Excluded[0] = rule.ID
	e.Digest = strings.Repeat("0", 64)
	if !j.effective.valid() || j.effective.Rules[0] != rule.Ref || j.effective.Digest == e.Digest {
		t.Fatal("opening evidence changed after publication")
	}
}

func TestInterruptedLineDoesNotBecomeEvidence(t *testing.T) {
	home, j, d := archivedJournal(t)
	tr, err := j.Begin(d, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = tr.Finish(Outcome{Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	info, err := j.File.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err = j.File.Truncate(info.Size() - 1); err != nil {
		t.Fatal(err)
	}
	if err = j.File.Close(); err != nil {
		t.Fatal(err)
	}
	report, err := RequestActivity(home, time.Time{}, tr.ID)
	if err != nil || len(report.Sessions) != 1 {
		t.Fatal(err, report)
	}
	s := report.Sessions[0]
	if s.State != "incomplete" || s.Reads != 0 || !slices.Equal(s.Incomplete, []string{tr.ID}) {
		t.Fatal("incomplete outcome trusted", s)
	}
}
