package main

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
	home := physicalDir(t)
	j, err := openSessionJournal(home, physicalDir(t), sessionInfo{Provider: "changes", Agent: "sh"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { j.file.Close() })
	g := sampleKube(home)
	b := &broker{testScope, func(...string) ([]byte, error) { t.Error("unexpected AWS command"); return nil, errDenied }}
	b.RoleID = "AROA12345678901234567"
	k := &kubeSession{grant: g, home: home}
	q := newChangeQueue(context.Background(), j, home, physicalDir(t), "sh", k, b)
	f := &changeFixture{q: q}
	q.inspect = func(s changeSpec, created time.Time) (inspectedChange, error) {
		step := changePreview{Spec: s, Before: 2, State: changeDigest(s.Name), Target: changeDigest(s)}
		if s.Platform == "ecs" {
			step.Current = "worker:6"
			step.Primary = changeDigest("old")
		}
		if s.Platform == "kube" && s.Version != "" {
			step.Current = "registry.test/shop/web:v1"
		}
		if s.Name == f.drift {
			step.State = changeDigest("changed")
		}
		return inspectedChange{preview: step, accepted: func() string { return changeDigest(s) }, observe: func(context.Context) workloadState { return ready }, apply: func() error {
			data, err := os.ReadFile(j.file.Name())
			if err != nil || !bytes.Contains(data, []byte(`"state":"approved"`)) || !bytes.Contains(data, []byte(`"state":"applying"`)) {
				t.Error("attempted write before recording approval and dispatch")
			}
			f.writes = append(f.writes, s.target())
			if s.Name == f.fail {
				return errUnconfirmed
			}
			if s.Name == f.deny {
				return errWriteRejected
			}
			return nil
		}}, nil
	}
	q.restore = func(r restoration, created time.Time) (inspectedChange, error) {
		s, ok := r.original.inverse()
		if !ok || s.Name == f.blockUndo {
			return inspectedChange{}, errDrift
		}
		return inspectedChange{preview: changePreview{Spec: s, State: changeDigest(s)}, accepted: func() string { return changeDigest(s) }, observe: func(context.Context) workloadState { return ready }, apply: func() error {
			data, err := os.ReadFile(j.file.Name())
			if err != nil || !bytes.Contains(data, []byte(`"state":"rolling_back"`)) {
				t.Error("restore before recording")
			}
			f.restored = append(f.restored, s.target())
			if s.Name == f.failUndo {
				return errUnconfirmed
			}
			return nil
		}}, nil
	}
	return f
}

func (f *changeFixture) request(t *testing.T, op, data string) changeReceipt {
	t.Helper()
	raw, err := f.q.handle([]string{"changes", op, data}, f.q.j)
	if err != nil {
		t.Fatal(err)
	}
	var r changeReceipt
	if err = json.Unmarshal(raw, &r); err != nil || !changeID.MatchString(r.ID) {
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
			if x.zeroDirection(false) != "" {
				line += "\nscale-to-zero " + x.Spec.target()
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
		if data, err := f.q.handle(strings.Fields(line), q.j); !errors.Is(err, errDenied) || data != nil {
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
	if _, err := newChangeFixture(t).q.receipt(r.ID); !errors.Is(err, errDenied) {
		t.Fatal("shared across sessions")
	}
	if err := q.j.close(false); err != nil {
		t.Fatal(err)
	}
	report := readSessions(t, q.home)
	if len(report.Sessions) != 1 || report.Sessions[0].Writes != 3 || report.Sessions[0].Reads != 0 || !strings.Contains(report.text(), r.ID) {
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
				path, _ := grantFile(q.home, "change", r.ID)
				data, _ := os.ReadFile(path)
				if err := os.WriteFile(path, bytes.Replace(data, []byte("api"), []byte("other"), 1), 0600); err != nil {
					t.Fatal(err)
				}
			case "wrong decision":
				if err := writeGrant(q.home, "decision", r.ID, changeDecision{ID: r.ID, Choice: "approve", Digest: changeDigest("wrong")}); err != nil {
					t.Fatal(err)
				}
			case "missing zero confirmation":
				if err := writeGrant(q.home, "decision", r.ID, changeDecision{ID: r.ID, Choice: "approve", Digest: e.digest}); err != nil {
					t.Fatal(err)
				}
			case "journal closed":
				decideForTest(t, q, r.ID, "approve")
				q.j.file.Close()
			case "inactive":
				q.j.close(false)
				if _, err := pendingReview(q.home, r.ID); err == nil {
					t.Fatal("review after session closed")
				}
			case "agent directory":
				dir := physicalDir(t)
				t.Setenv("PERMIT_SESSION", dir)
				if !errors.Is(changesCommand([]string{"review", r.ID}, strings.NewReader("approve\n"), io.Discard), errDenied) {
					t.Fatal("agent could review")
				}
				data, _ := json.Marshal(changeDecision{ID: r.ID, Choice: "approve", Digest: e.digest})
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
	q.inspect = func(s changeSpec, at time.Time) (inspectedChange, error) {
		x, err := inspect(s, at)
		apply := x.apply
		x.apply = func() error {
			close(started)
			select {
			case <-ctx.Done():
				return errDrift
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
	if err := q.j.decision([]string{"changes", "scope"}, nil); err != nil {
		t.Fatal(err)
	}
	close(release)
	for until := time.Now().Add(5 * time.Second); ; {
		raw, err := q.receipt(other.ID)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte("wait for next week")) {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("missing feedback %s", raw)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := q.j.outcome(nil, nil); err != nil {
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
	q.inspect = func(s changeSpec, at time.Time) (inspectedChange, error) {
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
	if q.update(e, -1, "approved") != nil || q.update(e, 0, "applying") != nil || q.j.file.Close() != nil {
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
			q.inspect = func(s changeSpec, at time.Time) (inspectedChange, error) {
				calls++
				x, err := inspect(s, at)
				if calls == len(r.Results)+1 {
					if name == "before dispatch" {
						q.j.file.Close()
					} else {
						apply := x.apply
						x.apply = func() error {
							err := apply()
							q.j.file.Close()
							return err
						}
					}
				}
				return x, err
			}
			q.poll(context.Background())
			e := q.entries[0]
			if name == "before dispatch" && (len(f.writes) != 0 || e.receipt.State != "failed") {
				t.Fatal(f.writes, e.receipt)
			}
			if name == "after first write" && (!slices.Equal(f.writes, []string{"kube api"}) || e.receipt.State != "unconfirmed" || e.receipt.Results[0].State != "unconfirmed") {
				t.Fatal(f.writes, e.receipt)
			}
			if !errors.Is(q.j.err, errHistory) || e.receipt.Results[1].State != "skipped" {
				t.Fatal(q.j.err, e.receipt)
			}
			if _, err := f.q.handle([]string{"changes", "propose", "kube other restart"}, q.j); !errors.Is(err, errHistory) {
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
	if _, err := f.q.handle([]string{"changes", "propose", "kube five restart"}, q.j); !errors.Is(err, errDenied) {
		t.Fatal(err)
	}
	r := q.entries[0].receipt
	decideForTest(t, q, r.ID, "approve")
	ctx, cancel := context.WithCancel(context.Background())
	inspect := q.inspect
	q.inspect = func(s changeSpec, at time.Time) (inspectedChange, error) {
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
		if names, err := grantNames(q.home, kind); err != nil || len(names) != 0 {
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
		path, err := grantFile(q.home, kind, r.ID)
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
	if err := writeGrant(q.home, "change", unrelated, "unrelated"); err != nil {
		t.Fatal(err)
	}
	g := sampleKube(q.home)
	if err := writeGrant(q.home, "kubectl", g.Name, g); err != nil {
		t.Fatal(err)
	}
	if err := q.j.file.Close(); err != nil {
		t.Fatal(err)
	}
	pruneReviews(q.home)
	for _, path := range paths {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("interrupted review remained", err)
		}
	}
	var saved string
	if err := readGrant(q.home, "change", unrelated, &saved); err != nil || saved != "unrelated" {
		t.Fatal("touched unrelated record", err)
	}
	if _, err := loadKube(q.home, g.Name); err != nil {
		t.Fatal("removed grant", err)
	}
	var out bytes.Buffer
	if err := changeStatus(&out, q.home, r.ID); err != nil || !strings.Contains(out.String(), "cancelled") || strings.Contains(out.String(), "private feedback") {
		t.Fatal(err, out.String())
	}
}

func TestChangeSessionIsolation(t *testing.T) {
	home, cwd := physicalDir(t), physicalDir(t)
	ctx := context.Background()
	g := sampleKube(home)
	if err := writeGrant(home, "kubectl", g.Name, g); err != nil {
		t.Fatal(err)
	}
	k := &kubeSession{home: home, grant: g, read: func(context.Context, string) ([]byte, error) {
		t.Fatal("unexpected Kubernetes read")
		return nil, errDenied
	}}
	b := &broker{testScope, func(...string) ([]byte, error) { t.Fatal("unexpected AWS call"); return nil, errDenied }}
	b.RoleID = changeRole
	if _, err := settings(home, cwd, &b.scope); err != nil {
		t.Fatal(err)
	}
	j, err := openSessionJournal(home, cwd, sessionInfo{Provider: "changes", Agent: "sh"})
	if err != nil {
		t.Fatal(err)
	}
	defer j.close(false)
	kubeOnly := newChangeQueue(ctx, j, home, cwd, "sh", k, nil)
	ecsOnly := newChangeQueue(ctx, j, home, cwd, "sh", nil, b)
	for _, tc := range []struct {
		handle requestHandler
		args   []string
	}{
		{kubeOnly.handle, []string{"changes", "propose", "kube api restart\necs worker restart"}},
		{ecsOnly.handle, []string{"changes", "propose", "ecs worker restart\nkube api restart"}},
		{kubeOnly.handle, []string{"ecs", "describe-services", "--cluster", "demo", "--services", "worker"}},
		{ecsOnly.handle, []string{"kubectl", "get", "deployments"}},
		{b.tracked, []string{"changes", "propose", "ecs worker restart"}},
		{k.handler(ctx), []string{"changes", "propose", "kube api restart"}},
	} {
		if _, err := tc.handle(tc.args, j); !errors.Is(err, errDenied) {
			t.Fatal(tc.args, err)
		}
	}
	if len(kubeOnly.entries)+len(ecsOnly.entries) != 0 {
		t.Fatal("out-of-scope proposal")
	}
	if _, err := ecsOnly.handle([]string{"changes", "propose", "ecs worker restart"}, nil); !errors.Is(err, errHistory) {
		t.Fatal(err)
	}
	report := readSessions(t, home)
	if len(report.Sessions) != 1 || report.Sessions[0].Blocked != 6 {
		t.Fatal(report)
	}
}
