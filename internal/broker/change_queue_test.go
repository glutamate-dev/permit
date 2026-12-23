package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/broker/internal/kubectl"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/cli/proxy"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

const mixedChange = "kube api replicas=3\necs worker restart\nkube queue replicas=0"

type changeFixture struct {
	q                         *changeQueue
	writes                    []string
	drift, fail               string
	deny, blockUndo, failUndo string
	restored                  []string
}

func newChangeFixture(t *testing.T) *changeFixture {
	t.Helper()
	home := testfixture.PhysicalDir(t)
	g := testfixture.Kube(home)
	b := &AWS{testfixture.Scope, func(...string) ([]byte, error) { t.Error("unexpected AWS command"); return nil, policy.ErrDenied }}
	b.RoleID = "AROA12345678901234567"
	k := &kubectl.Session{Grant: g, Home: home}
	cwd := testfixture.PhysicalDir(t)
	if _, err := settings.Checkout(home, cwd, &b.Scope); err != nil {
		t.Fatal(err)
	}
	if err := settings.SaveKube(home, g); err != nil {
		t.Fatal(err)
	}
	j, err := audit.OpenSession(home, cwd, audit.SessionInfo{Provider: "changes", Agent: "sh", Effective: audit.Evidence(changeGrants(k, b).Rules("session"))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { j.File.Close() })
	q := newChangeQueue(context.Background(), j, home, cwd, "sh", k, b)
	f := &changeFixture{q: q}
	q.inspect = func(s changes.Spec, created time.Time) (changes.Prepared, error) {
		step := changes.Preview{Spec: s, Before: 2, State: changes.Digest(s.Name), Target: changes.Digest(s)}
		if s.Platform == "ecs" {
			step.Current = "worker:6"
			step.Primary = changes.Digest("old")
		}
		if s.Platform == "kube" && s.Version != "" {
			step.Current = "registry.test/shop/web:v1"
		}
		if s.Name == f.drift {
			step.State = changes.Digest("changed")
		}
		return changes.Prepared{Preview: step, Accepted: func() string { return changes.Digest(s) }, Observe: func(context.Context) changes.WorkloadState { return changes.Ready }, Apply: func() error {
			data, err := os.ReadFile(j.File.Name())
			if err != nil || !bytes.Contains(data, []byte(`"state":"approved"`)) || !bytes.Contains(data, []byte(`"state":"applying"`)) {
				t.Error("attempted write before recording approval and dispatch")
			}
			f.writes = append(f.writes, s.Target())
			if s.Name == f.fail {
				return changes.ErrUnconfirmed
			}
			if s.Name == f.deny {
				return changes.ErrWriteRejected
			}
			return nil
		}}, nil
	}
	q.restore = func(r changes.Restoration, created time.Time) (changes.Prepared, error) {
		s, ok := r.Original.Inverse()
		if !ok || s.Name == f.blockUndo {
			return changes.Prepared{}, changes.ErrDrift
		}
		return changes.Prepared{Preview: changes.Preview{Spec: s, State: changes.Digest(s)}, Accepted: func() string { return changes.Digest(s) }, Observe: func(context.Context) changes.WorkloadState { return changes.Ready }, Apply: func() error {
			data, err := os.ReadFile(j.File.Name())
			if err != nil || !bytes.Contains(data, []byte(`"state":"rolling_back"`)) {
				t.Error("restore before recording")
			}
			f.restored = append(f.restored, s.Target())
			if s.Name == f.failUndo {
				return changes.ErrUnconfirmed
			}
			return nil
		}}, nil
	}
	return f
}

func (f *changeFixture) request(t *testing.T, op, data string) changes.Receipt {
	t.Helper()
	raw, err := f.q.handle([]string{"changes", op, data}, f.q.j)
	if err != nil {
		t.Fatal(err)
	}
	var r changes.Receipt
	if err = json.Unmarshal(raw, &r); err != nil || !changes.IDPattern.MatchString(r.ID) {
		t.Fatal(err, string(raw))
	}
	return r
}

func decideForTest(t *testing.T, q *changeQueue, id, line string) string {
	t.Helper()
	if line == "approve" {
		line += " " + id[len(id)-6:]
		p, err := pendingReview(q.home, id)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range p.Steps {
			if x.ZeroDirection(false) != "" {
				line += "\nscale-to-zero " + x.Spec.Target()
			}
		}
	}
	var out bytes.Buffer
	if err := reviewChange(q.home, id, strings.NewReader(line+"\n"), &out); err != nil {
		t.Fatal(err, out.String())
	}
	return out.String()
}

func TestChangeQueue(t *testing.T) {
	f := newChangeFixture(t)
	q := f.q
	r := f.request(t, "propose", mixedChange)
	if r.State != "pending" || len(r.Results) != 3 || len(f.writes) != 0 {
		t.Fatal(r)
	}
	q.poll(context.Background())
	var out bytes.Buffer
	if err := listChanges(&out, q.home); err != nil || !strings.Contains(out.String(), r.ID) {
		t.Fatal(err, out.String())
	}
	if got := f.request(t, "propose", mixedChange+"\n"); got.ID != r.ID {
		t.Fatal("duplicate proposal")
	}
	for _, line := range []string{"changes approve " + r.ID, "changes review " + r.ID, "changes reject " + r.ID,
		"ecs update-service --cluster demo --service worker --desired-count 3", "kubectl patch deployment api", "changes run sh", "mysql scope", "ec2 describe-instances"} {
		if data, err := f.q.handle(strings.Fields(line), q.j); !errors.Is(err, policy.ErrDenied) || data != nil {
			t.Error(line, err, string(data))
		}
	}
	for _, input := range []string{"approve\n", "yes\n", "approve wrong\n", "revise\n", "reject \x1b[31m\n", "approve " + r.ID[len(r.ID)-6:]} {
		if err := reviewChange(q.home, r.ID, strings.NewReader(input), io.Discard); err == nil {
			t.Fatal(input)
		}
	}
	decideForTest(t, q, r.ID, "")
	q.poll(context.Background())
	if len(f.writes) != 0 || f.request(t, "status", r.ID).State != "pending" {
		t.Fatal("unapproved write")
	}
	review := decideForTest(t, q, r.ID, "approve")
	for _, part := range []string{"kube api", "2 -> 3", "ecs worker", "WARNING", "2 -> 0", "Kubernetes", "namespace shop", "ECS · account", "no conditional update", "Plan SHA-256"} {
		if !strings.Contains(review, part) {
			t.Error(part, review)
		}
	}
	if err := reviewChange(q.home, r.ID, strings.NewReader("reject\n"), io.Discard); err == nil {
		t.Fatal("second reviewer overwrote approval")
	}
	q.poll(context.Background())
	q.poll(context.Background())
	r = f.request(t, "status", r.ID)
	if r.State != "applied" || !slices.Equal(f.writes, []string{"kube api", "ecs worker", "kube queue"}) {
		t.Fatal(r, f.writes)
	}
	if _, err := pendingReview(q.home, r.ID); err == nil {
		t.Fatal("finished review still available")
	}
	if got := f.request(t, "propose", mixedChange); got.ID != r.ID || got.State != "applied" {
		t.Fatal("replayed", got)
	}
	if _, err := newChangeFixture(t).q.receipt(r.ID); !errors.Is(err, policy.ErrDenied) {
		t.Fatal("shared across sessions")
	}
	if err := q.j.Close(false); err != nil {
		t.Fatal(err)
	}
	report := testfixture.Sessions(t, q.home)
	if len(report.Sessions) != 1 || report.Sessions[0].Writes != 3 || report.Sessions[0].Reads != 0 || !strings.Contains(report.Text(), r.ID) {
		t.Fatal(report)
	}
}

func TestChangeStopConditions(t *testing.T) {
	for _, tc := range []struct {
		name, choice, drift, fail, want string
		calls                           int
	}{
		{"decline", "reject unavailable right now", "", "", "rejected", 0},
		{"revision", "revise scale to four", "", "", "revise", 0},
		{"stale last target", "approve", "queue", "", "stale", 0},
		{"lost response", "approve", "", "api", "unconfirmed", 1},
		{"partial", "approve", "", "worker", "partial", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newChangeFixture(t)
			r := f.request(t, "propose", mixedChange)
			f.drift, f.fail = tc.drift, tc.fail
			decideForTest(t, f.q, r.ID, tc.choice)
			f.q.poll(context.Background())
			got := f.request(t, "status", r.ID)
			if got.State != tc.want || len(f.writes) != tc.calls || got.Guidance == "" || len(f.restored) > 0 {
				t.Fatal(got, f.writes)
			}
			if tc.choice != "approve" && got.Feedback == "" {
				t.Fatal("feedback missing")
			}
			if tc.want == "revise" {
				next := f.request(t, "propose", "kube api replicas=4")
				if next.ID == r.ID || next.State != "pending" || len(f.writes) > 0 {
					t.Fatal("revision must have its own approval", next)
				}
			}
			if tc.fail != "" && (got.Results[tc.calls-1].State != "unconfirmed" || got.Results[tc.calls].State != "skipped") {
				t.Fatal(got)
			}
			if tc.want == "partial" || tc.want == "unconfirmed" || tc.want == "rejected" {
				if dup := f.request(t, "propose", mixedChange); dup.ID != r.ID {
					t.Fatal(dup)
				}
			}
		})
	}
}

func TestChangeBindingAndRecording(t *testing.T) {
	for _, name := range []string{"altered review", "wrong decision", "missing zero confirmation", "journal closed", "inactive", "agent directory"} {
		t.Run(name, func(t *testing.T) {
			f := newChangeFixture(t)
			q := f.q
			r := f.request(t, "propose", mixedChange)
			e := q.entries[0]
			switch name {
			case "altered review":
				decideForTest(t, q, r.ID, "approve")
				path, _ := settings.GrantFile(q.home, "change", r.ID)
				data, _ := os.ReadFile(path)
				if err := os.WriteFile(path, bytes.Replace(data, []byte("api"), []byte("other"), 1), 0600); err != nil {
					t.Fatal(err)
				}
			case "wrong decision":
				if err := settings.PublishDecision(q.home, changes.Decision{Schema: changes.PlanSchema, ID: r.ID, Choice: "approve", Digest: changes.Digest("wrong")}); err != nil {
					t.Fatal(err)
				}
			case "missing zero confirmation":
				if err := settings.PublishDecision(q.home, changes.Decision{Schema: changes.PlanSchema, ID: r.ID, Choice: "approve", Digest: e.Digest}); err != nil {
					t.Fatal(err)
				}
			case "journal closed":
				decideForTest(t, q, r.ID, "approve")
				q.j.File.Close()
			case "inactive":
				q.j.Close(false)
				if _, err := pendingReview(q.home, r.ID); err == nil {
					t.Fatal("review after session closed")
				}
			case "agent directory":
				dir := testfixture.PhysicalDir(t)
				t.Setenv("PERMIT_SESSION", dir)
				if !errors.Is(proxy.Changes([]string{"review", r.ID}, strings.NewReader("approve\n"), io.Discard), policy.ErrDenied) {
					t.Fatal("agent could review")
				}
				data, _ := json.Marshal(changes.Decision{Schema: changes.PlanSchema, ID: r.ID, Choice: "approve", Digest: e.Digest})
				if err := os.WriteFile(filepath.Join(dir, "decision-"+r.ID+".json"), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			q.poll(context.Background())
			if len(f.writes) > 0 {
				t.Fatal(f.writes)
			}
		})
	}
}

func TestChangeDuringReview(t *testing.T) {
	f := newChangeFixture(t)
	q := f.q
	ctx, cancel := context.WithCancel(context.Background())
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	inspect := q.inspect
	q.inspect = func(s changes.Spec, at time.Time) (changes.Prepared, error) {
		x, err := inspect(s, at)
		apply := x.Apply
		x.Apply = func() error {
			close(started)
			select {
			case <-ctx.Done():
				return changes.ErrDrift
			case <-release:
				return apply()
			}
		}
		return x, err
	}
	go func() { defer close(done); q.watch(ctx) }()
	defer func() { cancel(); <-done }()
	r := f.request(t, "propose", "kube api restart")
	other := f.request(t, "propose", "ecs worker restart")
	if other.State != "pending" || other.ID == r.ID {
		t.Fatal(other)
	}
	decideForTest(t, q, r.ID, "approve")
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("decision was not consumed")
	}
	state := f.request(t, "status", r.ID)
	if state.State != "approved" || state.Results[0].State != "applying" {
		t.Fatal(state)
	}
	if _, err := f.q.handle([]string{"changes", "scope"}, q.j); err != nil {
		t.Fatal(err)
	}
	decideForTest(t, q, other.ID, "revise wait for next week")
	// Interleave an independent client request with the worker's result.
	trace, err := q.j.Begin(policy.Decide(policy.Builtin("changes.scope", 1), "changes scope", "changes.scope", "Session scope", nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	close(release)
	for until := time.Now().Add(5 * time.Second); ; {
		receipt, err := q.receipt(other.ID)
		if err != nil {
			t.Fatal(err)
		}
		if receipt.Feedback == "wait for next week" {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("missing feedback %+v", receipt)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := trace.Finish(audit.Outcome{Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	if state = f.request(t, "status", r.ID); state.State != "applied" {
		t.Fatal(state)
	}
	for _, tc := range []struct{ id, state, op string }{{r.ID, "applied", "#1 kube api restart"}, {other.ID, "skipped", "#1 ecs worker restart"}} {
		var out bytes.Buffer
		if err := changeStatus(&out, q.home, tc.id); err != nil || !strings.Contains(out.String(), tc.state) || !strings.Contains(out.String(), tc.op) || strings.Contains(out.String(), "next week") {
			t.Fatal(err, out.String())
		}
	}
}

func TestChangeDriftAfterFirstWrite(t *testing.T) {
	f := newChangeFixture(t)
	q := f.q
	inspect := q.inspect
	q.inspect = func(s changes.Spec, at time.Time) (changes.Prepared, error) {
		if len(f.writes) > 0 {
			f.drift = "worker"
		}
		return inspect(s, at)
	}
	r := f.request(t, "propose", mixedChange)
	decideForTest(t, q, r.ID, "approve")
	q.poll(context.Background())
	got := f.request(t, "status", r.ID)
	if got.State != "rolled_back" || got.Results[0].Rollback != "rolled_back" || got.Results[1].State != "stale" || got.Results[2].State != "skipped" || !slices.Equal(f.writes, []string{"kube api"}) || !slices.Equal(f.restored, f.writes) {
		t.Fatal(got, f.writes)
	}
}

func TestChangeInterruptedStatus(t *testing.T) {
	f := newChangeFixture(t)
	q := f.q
	r := f.request(t, "propose", mixedChange)
	e := q.entries[0]
	e.confirmedZero = e.plan.ZeroTargets(nil)
	if q.update(e, -1, "approved") != nil || q.update(e, 0, "applying") != nil || q.j.File.Close() != nil {
		t.Fatal("failed to simulate interrupt")
	}
	var out bytes.Buffer
	if err := changeStatus(&out, q.home, r.ID); err != nil || !strings.Contains(out.String(), "unconfirmed") || !strings.Contains(out.String(), "cancelled") || !strings.Contains(out.String(), "interrupted") {
		t.Fatal(err, out.String())
	}
	if _, err := pendingReview(q.home, r.ID); err == nil {
		t.Fatal("interrupted broker still active")
	}
}

func TestChangeRecordingFailureStopsDispatch(t *testing.T) {
	for _, name := range []string{"before dispatch", "after first write"} {
		t.Run(name, func(t *testing.T) {
			f := newChangeFixture(t)
			q := f.q
			r := f.request(t, "propose", mixedChange)
			decideForTest(t, q, r.ID, "approve")
			inspect := q.inspect
			calls := 0
			q.inspect = func(s changes.Spec, at time.Time) (changes.Prepared, error) {
				calls++
				x, err := inspect(s, at)
				if calls == len(r.Results)+1 {
					if name == "before dispatch" {
						q.j.File.Close()
					} else {
						apply := x.Apply
						x.Apply = func() error {
							err := apply()
							q.j.File.Close()
							return err
						}
					}
				}
				return x, err
			}
			q.poll(context.Background())
			e := q.entries[0]
			if name == "before dispatch" && (len(f.writes) != 0 || e.Receipt.State != "failed") {
				t.Fatal(f.writes, e.Receipt)
			}
			if name == "after first write" && (!slices.Equal(f.writes, []string{"kube api"}) || e.Receipt.State != "unconfirmed" || e.Receipt.Results[0].State != "unconfirmed") {
				t.Fatal(f.writes, e.Receipt)
			}
			if !errors.Is(q.j.Err, audit.ErrHistory) || e.Receipt.Results[1].State != "skipped" {
				t.Fatal(q.j.Err, e.Receipt)
			}
			if _, err := f.q.handle([]string{"changes", "propose", "kube other restart"}, q.j); !errors.Is(err, audit.ErrHistory) {
				t.Fatal(err)
			}
			if _, err := pendingReview(q.home, r.ID); err == nil {
				t.Fatal("failed dispatch still visible")
			}
		})
	}
}

func TestChangeQueueLimitsAndCancellation(t *testing.T) {
	f := newChangeFixture(t)
	q := f.q
	for _, target := range []string{"one", "two", "three", "four"} {
		f.request(t, "propose", "kube "+target+" restart")
	}
	if _, err := f.q.handle([]string{"changes", "propose", "kube five restart"}, q.j); !errors.Is(err, policy.ErrDenied) {
		t.Fatal(err)
	}
	r := q.entries[0].Receipt
	decideForTest(t, q, r.ID, "approve")
	ctx, cancel := context.WithCancel(context.Background())
	inspect := q.inspect
	q.inspect = func(s changes.Spec, at time.Time) (changes.Prepared, error) {
		cancel()
		return inspect(s, at)
	}
	q.poll(ctx)
	if len(f.writes) > 0 || f.request(t, "status", r.ID).State != "cancelled" {
		t.Fatal(f.writes)
	}
	for _, entry := range q.pending() {
		q.finish(entry, "cancelled", "")
	}
	for _, kind := range []string{"change", "decision"} {
		if names, err := settings.GrantNames(q.home, kind); err != nil || len(names) != 0 {
			t.Fatal(kind, names, err)
		}
	}
}

func TestChangePruneInterruptedReview(t *testing.T) {
	f := newChangeFixture(t)
	q := f.q
	r := f.request(t, "propose", "kube api restart")
	decideForTest(t, q, r.ID, "revise private feedback")
	paths := []string{}
	for _, kind := range []string{"change", "decision"} {
		path, err := settings.GrantFile(q.home, kind, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
	}
	pruneReviews(q.home)
	for _, path := range paths {
		if _, err := os.Stat(path); err != nil {
			t.Fatal("pruned too early", err)
		}
	}
	unrelated := "cs-abcdefghijklmnop"
	otherPath, err := settings.GrantFile(q.home, "change", unrelated)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otherPath, []byte("unrelated"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := q.j.File.Close(); err != nil {
		t.Fatal(err)
	}
	pruneReviews(q.home)
	for _, path := range paths {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("interrupted review remained", err)
		}
	}
	if saved, err := os.ReadFile(otherPath); err != nil || string(saved) != "unrelated" {
		t.Fatal("touched unrelated record", err)
	}
	if _, err := settings.LoadKube(q.home, q.base.Kube.Grant); err != nil {
		t.Fatal("removed grant", err)
	}
	var out bytes.Buffer
	if err := changeStatus(&out, q.home, r.ID); err != nil || !strings.Contains(out.String(), "cancelled") || strings.Contains(out.String(), "private feedback") {
		t.Fatal(err, out.String())
	}
}

func TestChangeSessionIsolation(t *testing.T) {
	home, cwd := testfixture.PhysicalDir(t), testfixture.PhysicalDir(t)
	ctx := context.Background()
	g := testfixture.Kube(home)
	if err := settings.SaveKube(home, g); err != nil {
		t.Fatal(err)
	}
	k := &kubectl.Session{Home: home, Grant: g, Read: func(context.Context, string) ([]byte, error) {
		t.Fatal("unexpected Kubernetes read")
		return nil, policy.ErrDenied
	}}
	b := &AWS{testfixture.Scope, func(...string) ([]byte, error) { t.Fatal("unexpected AWS call"); return nil, policy.ErrDenied }}
	b.RoleID = changeRole
	if _, err := settings.Checkout(home, cwd, &b.Scope); err != nil {
		t.Fatal(err)
	}
	kj := testfixture.ScopedJournal(t, home, "changes", changeGrants(k, nil).Rules("session"))
	ej := testfixture.ScopedJournal(t, home, "changes", changeGrants(nil, b).Rules("session"))
	kubeOnly := newChangeQueue(ctx, kj, home, cwd, "sh", k, nil)
	ecsOnly := newChangeQueue(ctx, ej, home, cwd, "sh", nil, b)
	for _, tc := range []struct {
		handle  requestHandler
		journal *audit.Journal
		args    []string
	}{
		{kubeOnly.handle, kj, []string{"changes", "propose", "kube api restart\necs worker restart"}},
		{ecsOnly.handle, ej, []string{"changes", "propose", "ecs worker restart\nkube api restart"}},
		{kubeOnly.handle, kj, []string{"ecs", "describe-services", "--cluster", "demo", "--services", "worker"}},
		{ecsOnly.handle, ej, []string{"kubectl", "get", "deployments"}},
		{b.Tracked, testfixture.ScopedJournal(t, home, "", b.Scope.Rules("session")), []string{"changes", "propose", "ecs worker restart"}},
		{kubeHandler(k, ctx), testfixture.ScopedJournal(t, home, "kubectl", k.Grant.Rules("session")), []string{"changes", "propose", "kube api restart"}},
	} {
		if _, err := tc.handle(tc.args, tc.journal); !errors.Is(err, policy.ErrDenied) {
			t.Fatal(tc.args, err)
		}
	}
	if len(kubeOnly.entries)+len(ecsOnly.entries) != 0 {
		t.Fatal("out-of-scope proposal")
	}
	if _, err := ecsOnly.handle([]string{"changes", "propose", "ecs worker restart"}, nil); !errors.Is(err, audit.ErrHistory) {
		t.Fatal(err)
	}
	report := testfixture.Sessions(t, home)
	blocked := 0
	for _, s := range report.Sessions {
		blocked += s.Blocked
	}
	if len(report.Sessions) != 4 || blocked != 6 {
		t.Fatal(report)
	}
}
