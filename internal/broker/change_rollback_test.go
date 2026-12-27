package broker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/broker/internal/kubectl"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/cli/proxy"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func (f *changeFixture) factory(_ context.Context, home string, j *audit.Journal, _ changes.Plan) *changeQueue {
	return &changeQueue{home: home, j: j, changeTarget: &changeTarget{restore: f.q.restore}}
}

func rollbackLine(id string) io.Reader {
	return strings.NewReader("rollback " + id[len(id)-6:] + "\n")
}

func TestChangeAutomaticRecovery(t *testing.T) {
	for _, tc := range []struct {
		name, blocked, uncertain, state string
		restored                        []string
	}{
		{"reverse", "", "", "rolled_back", []string{"ecs worker", "kube api"}},
		{"drift", "worker", "", "partial", []string{"kube api"}},
		{"unknown undo", "", "worker", "partial", []string{"ecs worker"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newChangeFixture(t)
			q := f.q
			f.deny, f.blockUndo, f.failUndo = "queue", tc.blocked, tc.uncertain
			r := f.request(t, "propose", mixedRelease+"\nkube queue replicas=0\necs extra restart")
			text := decideForTest(t, q, r.ID, "approve")
			for _, part := range []string{"Automatic rollback", "#2 ecs worker", "worker:7\" -> \"worker:6", "web:v2\" -> \"registry.test/shop/web:v1", "Stop all writes on a timeout"} {
				if !strings.Contains(text, part) {
					t.Fatal(part, text)
				}
			}
			q.poll(context.Background())
			got := f.request(t, "status", r.ID)
			if got.State != tc.state || got.Results[2].State != "denied" || got.Results[3].State != "skipped" || len(f.writes) != 3 || !slices.Equal(f.restored, tc.restored) {
				t.Fatal(got, f.writes, f.restored)
			}
			if tc.blocked != "" && got.Results[1].Rollback != "rollback_blocked" || tc.uncertain != "" && got.Results[1].Rollback != "rollback_unconfirmed" {
				t.Fatal(got)
			}
			if again := f.request(t, "propose", mixedRelease+"\nkube queue replicas=0\necs extra restart"); again.ID != r.ID {
				t.Fatal("replayed", again)
			}
			if err := q.j.Close(false); err != nil {
				t.Fatal(err)
			}
			report := testfixture.Sessions(t, q.home)
			confirmed := len(tc.restored)
			if tc.uncertain != "" {
				confirmed--
			}
			if len(report.Sessions) != 1 || report.Sessions[0].Restores != confirmed || strings.Contains(report.Text(), "worker:7") {
				t.Fatal(report)
			}
		})
	}
}

func TestChangeRestartRecovery(t *testing.T) {
	f := newChangeFixture(t)
	f.deny = "queue"
	r := f.request(t, "propose", "kube api restart\necs worker desired=3 restart\nkube queue replicas=0")
	text := decideForTest(t, f.q, r.ID, "approve")
	if !strings.Contains(text, "restart cannot be undone") {
		t.Fatal(text)
	}
	f.q.poll(context.Background())
	got := f.request(t, "status", r.ID)
	if got.State != "partial" || got.Results[0].Rollback != "irreversible" || got.Results[1].Rollback != "count_restored" || !slices.Equal(f.restored, []string{"ecs worker"}) {
		t.Fatal(got, f.restored)
	}
}

func TestChangeManualRecovery(t *testing.T) {
	for _, mode := range []string{"active", "closed", "uncertain", "manual drift", "tampering", "pruned"} {
		t.Run(mode, func(t *testing.T) {
			f := newChangeFixture(t)
			q := f.q
			if mode == "uncertain" {
				f.fail = "worker"
			}
			r := f.request(t, "propose", mixedRelease)
			decideForTest(t, q, r.ID, "approve")
			q.poll(context.Background())
			if len(f.restored) != 0 {
				t.Fatal("unexpected automatic restore")
			}
			if mode != "active" {
				if err := q.j.Close(false); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "tampering" {
				file := q.j.File.Name() + "." + r.ID + ".json"
				raw, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(file, bytes.Replace(raw, []byte("web:v1"), []byte("web:v9"), 1), 0600); err != nil {
					t.Fatal(err)
				}
				if err := manualRollback(q.home, r.ID, rollbackLine(r.ID), io.Discard, f.factory); !errors.Is(err, errRecovery) || len(f.restored) != 0 {
					t.Fatal(err)
				}
				return
			}
			if mode == "pruned" {
				_, lock, err := lockRecovery(q.home, r.ID)
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Close()
				if _, other, err := lockRecovery(q.home, r.ID); err == nil {
					other.Close()
					t.Fatal("two reviewers")
				}
				dir := filepath.Dir(q.j.File.Name())
				if err = audit.PruneHistory(dir, time.Time{}, 0); err != nil {
					t.Fatal(err)
				}
				if _, err = os.Stat(q.j.File.Name()); err != nil {
					t.Fatal("removed locked recovery", err)
				}
				lock.Close()
				if err = audit.PruneHistory(dir, time.Time{}, 0); err != nil {
					t.Fatal(err)
				}
				files, err := os.ReadDir(dir)
				if err != nil || len(files) != 0 {
					t.Fatal(err, files)
				}
				return
			}
			var out bytes.Buffer
			if err := manualRollback(q.home, r.ID, strings.NewReader("\n"), &out, f.factory); err != nil || len(f.restored) != 0 {
				t.Fatal(err, out.String())
			}
			if !strings.Contains(out.String(), "Restore") || mode == "uncertain" && !strings.Contains(out.String(), "uncertain outcome") {
				t.Fatal(out.String())
			}
			if err := manualRollback(q.home, r.ID, strings.NewReader("yes\n"), io.Discard, f.factory); err == nil || len(f.restored) != 0 {
				t.Fatal(err)
			}
			if mode == "manual drift" {
				original := q.restore
				calls := 0
				q.restore = func(r changes.Restoration, at time.Time) (changes.Prepared, error) {
					calls++
					x, err := original(r, at)
					if calls > 2 {
						x.Preview.State = changes.Digest("drift")
					}
					return x, err
				}
			}
			out.Reset()
			err := manualRollback(q.home, r.ID, rollbackLine(r.ID), &out, f.factory)
			if mode == "manual drift" {
				if err == nil || len(f.restored) != 0 || !strings.Contains(out.String(), "rollback_blocked") {
					t.Fatal(err, out.String(), f.restored)
				}
				return
			}
			if err != nil || !slices.Equal(f.restored, []string{"ecs worker", "kube api"}) || !strings.Contains(out.String(), "manual rollback") || !strings.Contains(out.String(), "rolled_back") {
				t.Fatal(err, out.String(), f.restored)
			}
			if mode == "active" {
				notices := q.j.TakeNotices([]string{"kubectl", "scope"})
				if len(notices) != 1 || notices[0].State != "rolled_back" {
					t.Fatal("obsolete notice", notices)
				}
				got := f.request(t, "status", r.ID)
				if got.State != "rolled_back" || got.Results[1].Rollback != "rolled_back" {
					t.Fatal(got)
				}
			}
			if err = manualRollback(q.home, r.ID, rollbackLine(r.ID), io.Discard, f.factory); err == nil || len(f.restored) != 2 {
				t.Fatal("replayed recovery", err)
			}
			report := testfixture.Sessions(t, q.home)
			if len(report.Sessions) != 1 || report.Sessions[0].Restores != 2 || report.Sessions[0].State == "incomplete" {
				t.Fatal(report)
			}
		})
	}
}

func TestChangeNotice(t *testing.T) {
	f := newChangeFixture(t)
	f.deny = "worker"
	r := f.request(t, "propose", mixedChange)
	decideForTest(t, f.q, r.ID, "approve")
	f.q.poll(context.Background())
	notices := f.q.j.TakeNotices([]string{"kubectl", "scope"})
	if len(notices) != 1 || len(f.q.j.TakeNotices(nil)) != 0 {
		t.Fatal(notices)
	}
	var text bytes.Buffer
	notices[0].Print(&text)
	changes.Notice{ID: r.ID, State: "untrusted"}.Print(&text)
	changes.Notice{ID: "bad\nid", State: "applied"}.Print(&text)
	if !strings.Contains(text.String(), "rolled_back") || !strings.Contains(text.String(), r.ID) || strings.Count(text.String(), "\n") != 1 {
		t.Fatal(text.String())
	}
	t.Setenv("PERMIT_SESSION", testfixture.PhysicalDir(t))
	if err := proxy.Changes([]string{"rollback", r.ID}, rollbackLine(r.ID), io.Discard); !errors.Is(err, policy.ErrDenied) {
		t.Fatal(err)
	}
	if _, err := f.q.handle([]string{"changes", "rollback", r.ID}, f.q.j); !errors.Is(err, policy.ErrDenied) {
		t.Fatal(err)
	}
}

func TestChangeRecoveryList(t *testing.T) {
	f := newChangeFixture(t)
	q := f.q
	r := f.request(t, "propose", mixedRelease)
	check := func(want bool) {
		t.Helper()
		var out bytes.Buffer
		if err := listRecoveries(&out, q.home); err != nil || strings.Contains(out.String(), r.ID) != want || strings.Contains(out.String(), "registry.test") || strings.Contains(out.String(), "worker:7") {
			t.Fatal(err, out.String())
		}
	}
	check(false)
	decideForTest(t, q, r.ID, "approve")
	q.poll(context.Background())
	check(true)
	if err := q.j.Close(false); err != nil {
		t.Fatal(err)
	}
	check(true)
	if err := manualRollback(q.home, r.ID, rollbackLine(r.ID), io.Discard, f.factory); err != nil {
		t.Fatal(err)
	}
	check(false)
	dir := filepath.Dir(q.j.File.Name())
	if err := audit.PruneHistory(dir, time.Now().Add(time.Hour), 1<<30); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal(err, entries)
	}
}

func TestChangePreconditionFailure(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		stale bool
	}{
		{"unknown target", changes.ErrChangeState, false},
		{"unavailable", context.DeadlineExceeded, false},
		{"already changed", changes.ErrNoEffect, true},
		{"other task family", policy.ScopeError("changed family"), true},
		{"other role", awscli.ErrRoleChanged, true},
		{"other context", kubectl.ErrChanged, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newChangeFixture(t)
			q := f.q
			inspect := q.inspect
			q.inspect = func(s changes.Spec, at time.Time) (changes.Prepared, error) {
				if len(f.writes) > 0 {
					return changes.Prepared{}, tc.err
				}
				return inspect(s, at)
			}
			r := f.request(t, "propose", mixedRelease)
			decideForTest(t, q, r.ID, "approve")
			q.poll(context.Background())
			got := f.request(t, "status", r.ID)
			state, step, restores := "partial", "blocked", 0
			if tc.stale {
				state, step, restores = "rolled_back", "stale", 1
			}
			if got.State != state || got.Results[1].State != step || len(f.restored) != restores || len(f.writes) != 1 {
				t.Fatal(got, f.restored)
			}
		})
	}
}

func TestChangeNoRollbackWithoutJournal(t *testing.T) {
	f := newChangeFixture(t)
	q := f.q
	f.deny = "worker"
	restore := q.restore
	q.restore = func(r changes.Restoration, at time.Time) (changes.Prepared, error) {
		q.j.File.Close()
		return restore(r, at)
	}
	r := f.request(t, "propose", mixedRelease)
	decideForTest(t, q, r.ID, "approve")
	q.poll(context.Background())
	if !errors.Is(q.j.Err, audit.ErrHistory) || len(f.restored) != 0 || q.entries[0].Receipt.State != "unconfirmed" {
		t.Fatal(q.j.Err, f.restored, q.entries[0].Receipt)
	}
}

func TestChangePreflightDistinguishesDriftAndUnreadableTargets(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{context.DeadlineExceeded, "blocked"},
		{changes.ErrChangeState, "blocked"},
		{changes.ErrDrift, "stale"},
		{kubectl.ErrChanged, "stale"},
	} {
		f := newChangeFixture(t)
		q := f.q
		r := f.request(t, "propose", mixedRelease)
		decideForTest(t, q, r.ID, "approve")
		q.inspect = func(changes.Spec, time.Time) (changes.Prepared, error) {
			return changes.Prepared{}, tc.err
		}
		q.poll(context.Background())
		got := f.request(t, "status", r.ID)
		if got.State != tc.want || got.Results[0].State != tc.want || len(f.writes) > 0 || len(f.restored) > 0 {
			t.Fatal(tc.err, got)
		}
	}
}
