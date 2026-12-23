package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestChangeLiveSessionReview(t *testing.T) {
	f := newChangeFixture(t)
	q := f.q
	r := f.request(t, "propose", "kube api replicas=3")
	p := q.entries[0].plan
	data, err := json.Marshal(p)
	if err != nil || bytes.Contains(data, []byte("Expires")) || !p.VerifyReady {
		t.Fatal(string(data), err)
	}
	// A broker still holding the journal lock may wait for review overnight.
	p.ID = "cs-abcdefghijklmnop"
	p.Created = p.Created.Add(-24 * time.Hour)
	e := &queuedChange{plan: p, digest: changeDigest(p), receipt: changeReceipt{
		ID: p.ID, State: "pending", Results: []changeResult{{Target: p.Steps[0].Spec.target(), State: "waiting"}},
	}}
	q.entries = append(q.entries, e)
	if q.audit(e, -1, "pending") != nil || q.audit(e, 0, "waiting") != nil {
		t.Fatal(q.j.err)
	}
	if err := writeGrant(q.home, "change", p.ID, p); err != nil {
		t.Fatal(err)
	}
	pruneReviews(q.home)
	if _, err := pendingReview(q.home, p.ID); err != nil {
		t.Fatal(err)
	}
	decideForTest(t, q, p.ID, "approve")
	q.poll(context.Background())
	if len(f.writes) != 1 || f.request(t, "status", p.ID).State != "applied" {
		t.Fatal("old proposal was not executed", f.writes)
	}
	if err := q.j.close(false); err != nil {
		t.Fatal(err)
	}
	if _, err := pendingReview(q.home, r.ID); err == nil {
		t.Fatal("closed session still reviewable")
	}
	pruneReviews(q.home)
	for _, kind := range []string{"change", "decision"} {
		if names, err := grantNames(q.home, kind); err != nil || len(names) != 0 {
			t.Fatal(kind, names, err)
		}
	}
}

func TestChangeScaleToZeroReview(t *testing.T) {
	f := newChangeFixture(t)
	q := f.q
	r := f.request(t, "propose", "kube api replicas=0\necs worker desired=0")
	approve := "approve " + r.ID[len(r.ID)-6:] + "\n"
	for _, input := range []string{"", "\n", "yes\n", "scale-to-zero ecs worker\n", "scale-to-zero kube api\n", "scale-to-zero kube api\nscale-to-zero kube api\n", "scale-to-zero kube api\nscale-to-zero ecs worker"} {
		var out bytes.Buffer
		if err := reviewChange(q.home, r.ID, strings.NewReader(approve+input), &out); err == nil || !strings.Contains(out.String(), "scale-to-zero kube api") {
			t.Fatalf("incomplete confirmation %q: %v %s", input, err, out.String())
		}
		q.poll(context.Background())
		if len(f.writes) != 0 || f.request(t, "status", r.ID).State != "pending" {
			t.Fatal(f.writes)
		}
	}
	if err := reviewChange(q.home, r.ID, strings.NewReader(approve+"scale-to-zero kube api\nscale-to-zero ecs worker\n"), io.Discard); err != nil {
		t.Fatal(err)
	}
	q.poll(context.Background())
	if len(f.writes) != 2 || f.request(t, "status", r.ID).State != "applied" {
		t.Fatal(f.writes)
	}
}

func TestChangeRecoveryToZeroReview(t *testing.T) {
	f := newChangeFixture(t)
	q := f.q
	inspect := q.inspect
	q.inspect = func(s changeSpec, at time.Time) (inspectedChange, error) {
		x, err := inspect(s, at)
		x.preview.Before = 0
		return x, err
	}
	r := f.request(t, "propose", "ecs worker desired=3")
	code := r.ID[len(r.ID)-6:] + "\n"
	var out bytes.Buffer
	if err := reviewChange(q.home, r.ID, strings.NewReader("approve "+code), &out); err == nil || !strings.Contains(out.String(), "rollback would stop") {
		t.Fatal(err, out.String())
	}
	if err := reviewChange(q.home, r.ID, strings.NewReader("approve "+code+"scale-to-zero ecs worker\n"), io.Discard); err != nil {
		t.Fatal(err)
	}
	q.poll(context.Background())
	if err := q.j.close(false); err != nil {
		t.Fatal(err)
	}
	if err := manualRollback(q.home, r.ID, rollbackLine(r.ID), io.Discard, f.factory); err == nil || len(f.restored) > 0 {
		t.Fatal("restored zero without confirmation", err, f.restored)
	}
	if err := manualRollback(q.home, r.ID, strings.NewReader("rollback "+code+"scale-to-zero ecs worker\n"), io.Discard, f.factory); err != nil || len(f.restored) != 1 {
		t.Fatal(err, f.restored)
	}
}

func TestChangeVerificationOrder(t *testing.T) {
	f := newChangeFixture(t)
	q := f.q
	q.interval = time.Millisecond
	inspect := q.inspect
	checks := 0
	q.inspect = func(s changeSpec, at time.Time) (inspectedChange, error) {
		x, err := inspect(s, at)
		if s.Name == "api" {
			x.observe = func(context.Context) workloadState {
				checks++
				state := f.request(t, "status", q.entries[0].plan.ID)
				if len(f.writes) != 1 || state.Results[0].State != "verifying" || state.Results[1].State != "waiting" {
					t.Fatal(state, f.writes)
				}
				if checks == 1 {
					return progressing
				}
				return ready
			}
		}
		return x, err
	}
	r := f.request(t, "propose", mixedRelease)
	decideForTest(t, q, r.ID, "approve")
	q.poll(context.Background())
	got := f.request(t, "status", r.ID)
	if checks != 2 || got.State != "applied" || !slices.Equal(f.writes, []string{"kube api", "ecs worker"}) {
		t.Fatal(checks, got, f.writes)
	}
}

func TestChangeVerificationFailure(t *testing.T) {
	for _, tc := range []struct {
		name          string
		state, result workloadState
	}{
		{"failed rollout", rolloutFailed, rolloutFailed},
		{"drifted", checkDrift, checkDrift},
		{"unreadable", checkUnknown, checkUnknown},
		{"timeout", progressing, checkTimeout},
		{"unknown state", "other", checkUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newChangeFixture(t)
			q := f.q
			q.interval, q.timeout = time.Millisecond, 50*time.Millisecond
			inspect := q.inspect
			q.inspect = func(s changeSpec, at time.Time) (inspectedChange, error) {
				x, err := inspect(s, at)
				if s.Name == "worker" {
					x.observe = func(context.Context) workloadState { return tc.state }
				}
				return x, err
			}
			r := f.request(t, "propose", mixedRelease+"\nkube queue replicas=4")
			decideForTest(t, q, r.ID, "approve")
			q.poll(context.Background())
			got := f.request(t, "status", r.ID)
			if len(f.writes) != 2 || got.Results[1].State != string(tc.result) || got.Results[2].State != "skipped" {
				t.Fatal(got, f.writes)
			}
			if err := q.j.close(false); err != nil {
				t.Fatal(err)
			}
			report := readSessions(t, q.home)
			if len(report.Sessions) != 1 {
				t.Fatal(report)
			}
			info := report.Sessions[0]
			if tc.state == rolloutFailed {
				if got.State != "rolled_back" || !slices.Equal(f.restored, []string{"ecs worker", "kube api"}) || info.Writes != 4 || info.Restores != 2 {
					t.Fatal(got, f.restored, info)
				}
				return
			}
			if got.State != "unconfirmed" || len(f.restored) != 0 || info.Writes != 2 || info.Restores != 0 {
				t.Fatal(got, f.restored, info)
			}
			e, err := recordedChange(q.j.file.Name(), q.entries[0].plan)
			if err != nil || e.accepted[1] == "" || e.accepted != q.entries[0].accepted {
				t.Fatal(err)
			}
			if err := manualRollback(q.home, r.ID, rollbackLine(r.ID), io.Discard, f.factory); err != nil || len(f.restored) != 2 {
				t.Fatal(err, f.restored)
			}
		})
	}
}

func TestChangeRecoveryVerificationFailure(t *testing.T) {
	for _, state := range []workloadState{rolloutFailed, checkDrift, checkUnknown, progressing} {
		t.Run(string(state), func(t *testing.T) {
			f := newChangeFixture(t)
			q := f.q
			q.interval, q.timeout = time.Millisecond, 50*time.Millisecond
			restore := q.restore
			q.restore = func(r restoration, at time.Time) (inspectedChange, error) {
				x, err := restore(r, at)
				x.observe = func(context.Context) workloadState { return state }
				return x, err
			}
			f.deny = "queue"
			r := f.request(t, "propose", mixedRelease+"\nkube queue replicas=4")
			decideForTest(t, q, r.ID, "approve")
			q.poll(context.Background())
			got := f.request(t, "status", r.ID)
			expected := state
			if expected == progressing {
				expected = checkTimeout
			}
			if got.State != "partial" || got.Results[1].Rollback != recoveryCheckState(expected) || !slices.Equal(f.restored, []string{"ecs worker"}) {
				t.Fatal(got, f.restored)
			}
			data, err := os.ReadFile(q.j.file.Name())
			if err != nil || !bytes.Contains(data, []byte(`"state":"checking_restore"`)) {
				t.Fatal(err, string(data))
			}
		})
	}
}

func TestChangeInterruptedVerification(t *testing.T) {
	for _, stage := range []string{"verifying", "checking_restore"} {
		t.Run(stage, func(t *testing.T) {
			f := newChangeFixture(t)
			q := f.q
			r := f.request(t, "propose", "kube api replicas=3")
			e := q.entries[0]
			if err := retainRecovery(q.home, e.plan); err != nil {
				t.Fatal(err)
			}
			e.accepted[0] = changeDigest(e.plan.Steps[0].Spec)
			if q.update(e, -1, "approved") != nil || q.update(e, 0, "applying") != nil || q.update(e, 0, "verifying") != nil {
				t.Fatal(q.j.err)
			}
			want := "verify_unknown"
			if stage == "checking_restore" {
				if q.update(e, 0, "rollout_failed") != nil || q.update(e, -1, "rolling_back") != nil || q.update(e, 0, "rolling_back") != nil || q.update(e, 0, "checking_restore") != nil {
					t.Fatal(q.j.err)
				}
				want = "restore_unknown"
			}
			if err := manualRollback(q.home, r.ID, rollbackLine(r.ID), io.Discard, f.factory); err == nil || len(f.restored) != 0 {
				t.Fatal("manual recovery raced a live write", err)
			}
			if err := q.j.file.Close(); err != nil {
				t.Fatal(err)
			}
			got, err := recordedChange(q.j.file.Name(), e.plan)
			if err != nil || got.receipt.State != "interrupted" || got.accepted != e.accepted || !got.candidate(0, true) {
				t.Fatal(err, got)
			}
			var out bytes.Buffer
			if err := changeStatus(&out, q.home, r.ID); err != nil || !strings.Contains(out.String(), want) || !strings.Contains(out.String(), "interrupted") {
				t.Fatal(err, out.String())
			}
			if err := manualRollback(q.home, r.ID, rollbackLine(r.ID), io.Discard, f.factory); err != nil || len(f.restored) != 1 {
				t.Fatal(err, f.restored)
			}
		})
	}
}

func TestChangeLegacyRecovery(t *testing.T) {
	f := newChangeFixture(t)
	q := f.q
	created := time.Now().UTC().Add(-time.Hour)
	x, err := q.inspect(testSpec(t, "kube api replicas=3"), created)
	if err != nil {
		t.Fatal(err)
	}
	// The checkpoint format bound an expiry to the journal digest. Its old
	// approval cannot be reused, but the reviewed recovery must remain readable.
	old := struct {
		ID, Session, Agent, Workspace string
		Created, Expires              time.Time
		Kube                          *changeKubeScope `json:",omitempty"`
		ECS                           *scope           `json:",omitempty"`
		Steps                         []changePreview
		AutoRollback                  bool
	}{"cs-abcdefghijklmnop", filepath.Base(q.j.file.Name()), q.base.Agent, q.base.Workspace, created, created.Add(15 * time.Minute), q.base.Kube, q.base.ECS, []changePreview{x.preview}, true}
	data, err := json.Marshal(old)
	var p changePlan
	if err != nil || json.Unmarshal(data, &p) != nil || changeDigest(p) != changeDigest(old) || !p.valid() {
		t.Fatal("recovery digest changed", err)
	}
	if err := writeGrant(q.home, "change", p.ID, p); err != nil {
		t.Fatal(err)
	}
	if _, err := pendingReview(q.home, p.ID); err == nil {
		t.Fatal("accepted a legacy review")
	}
	if err := retainRecovery(q.home, p); err != nil {
		t.Fatal(err)
	}
	e := &queuedChange{plan: p, digest: changeDigest(old)}
	e.accepted[0] = changeDigest(x.preview.Spec)
	if q.audit(e, -1, "approved") != nil || q.audit(e, 0, "applying") != nil || q.audit(e, 0, "applied") != nil || q.audit(e, -1, "applied") != nil || q.j.close(false) != nil {
		t.Fatal(q.j.err)
	}
	var out bytes.Buffer
	if err := changeStatus(&out, q.home, p.ID); err != nil || !strings.Contains(out.String(), "acceptance only") {
		t.Fatal(err, out.String())
	}
	if err := manualRollback(q.home, p.ID, rollbackLine(p.ID), io.Discard, f.factory); err != nil || len(f.restored) != 1 {
		t.Fatal(err, f.restored)
	}
}

func TestChangeVerificationRecordingFailure(t *testing.T) {
	f := newChangeFixture(t)
	q := f.q
	inspect := q.inspect
	q.inspect = func(s changeSpec, created time.Time) (inspectedChange, error) {
		x, err := inspect(s, created)
		x.observe = func(context.Context) workloadState { return rolloutFailed }
		return x, err
	}
	restore := q.restore
	q.restore = func(r restoration, created time.Time) (inspectedChange, error) {
		q.j.file.Close()
		return restore(r, created)
	}
	r := f.request(t, "propose", "kube api replicas=3")
	decideForTest(t, q, r.ID, "approve")
	q.poll(context.Background())
	e := q.entries[0]
	if e.receipt.State != "unconfirmed" || e.receipt.Results[0].State != "rollout_failed" || len(f.writes) != 1 || len(f.restored) != 0 {
		t.Fatal(e.receipt, f.writes, f.restored)
	}
}

func TestChangeFailureRecheck(t *testing.T) {
	for _, mode := range []string{"lost access", "failure cleared", "session closed"} {
		t.Run(mode, func(t *testing.T) {
			f := newChangeFixture(t)
			q := f.q
			inspect, restore := q.inspect, q.restore
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			q.inspect = func(s changeSpec, at time.Time) (inspectedChange, error) {
				x, err := inspect(s, at)
				if s.Name == "worker" {
					x.observe = func(context.Context) workloadState {
						if mode == "session closed" {
							cancel()
						}
						return rolloutFailed
					}
				}
				return x, err
			}
			q.restore = func(r restoration, at time.Time) (inspectedChange, error) {
				if !r.requireFailure || r.original.Spec.Name != "worker" {
					t.Fatal("unsafe automatic recovery")
				}
				if mode == "lost access" {
					return inspectedChange{}, errChangeState
				}
				x, err := restore(r, at)
				x.apply = func() error { return errDrift }
				return x, err
			}
			r := f.request(t, "propose", mixedRelease)
			decideForTest(t, q, r.ID, "approve")
			q.poll(ctx)
			got := f.request(t, "status", r.ID)
			if len(f.writes) != 2 || len(f.restored) != 0 || got.Results[0].Rollback != "" {
				t.Fatal(got, f.restored)
			}
			if mode == "session closed" {
				if got.State != "unconfirmed" || got.Results[1].State != "verify_unknown" {
					t.Fatal(got)
				}
			} else if got.State != "partial" || got.Results[1].Rollback != "rollback_blocked" {
				t.Fatal(got)
			}
		})
	}
}
