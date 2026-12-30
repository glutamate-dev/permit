package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

// sessionFixture is a real session on real saved switches. Only the host
// CLI behind it is replaced.
type sessionFixture struct {
	t               *testing.T
	home, workspace string
	j               *audit.Journal
	q               *changeQueue
	c               *clients
	read            func(...string) ([]byte, error)
	writes          int
}

func newSessionFixture(t *testing.T, on ...string) *sessionFixture {
	t.Helper()
	f := &sessionFixture{t: t, home: testfixture.PhysicalDir(t), workspace: testfixture.PhysicalDir(t)}
	s := testfixture.Scope
	s.RoleID = changeRole
	if _, err := settings.Checkout(f.home, f.workspace, &s); err != nil {
		t.Fatal(err)
	}
	f.off("aws")
	if len(on) > 0 {
		f.on(on...)
	}
	f.read = func(args ...string) ([]byte, error) {
		if args[0] == "sts" {
			return []byte(`{"Account":"000000000000","Arn":"arn:aws:sts::000000000000:assumed-role/Analyst/session","UserId":"` + changeRole + `:session"}`), nil
		}
		return testfixture.Read(args...)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	f.c = &clients{ctx: ctx, home: f.home, aws: fixedAWS(&AWS{s, func(args ...string) ([]byte, error) { return f.read(args...) }})}
	load := func() access.Grants { return settings.LoadAccess(f.home, f.workspace) }
	info := audit.SessionInfo{Provider: "session", Agent: "sh", Effective: audit.Evidence(load().Rules("session"))}
	if len(on) > 0 {
		info.Account, info.Region = s.Account[8:], s.Region
	}
	var err error
	if f.j, err = audit.OpenSession(f.home, f.workspace, info); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.j.File.Close() })
	f.q = connect(f.c, f.workspace, "sh", load, f.j)
	return f
}

func (f *sessionFixture) on(ids ...string) {
	f.t.Helper()
	if err := settings.SwitchOn(f.home, f.workspace, ids, ""); err != nil {
		f.t.Fatal(ids, err)
	}
}

func (f *sessionFixture) off(ids ...string) {
	f.t.Helper()
	if err := settings.SwitchOff(f.home, f.workspace, ids); err != nil {
		f.t.Fatal(ids, err)
	}
}

func (f *sessionFixture) ask(line string) error {
	f.t.Helper()
	_, err := f.q.handle(strings.Fields(line), f.j)
	return err
}

// Replace provider inspection and writes, but keep the reviewed scope.
func (f *sessionFixture) propose(text string) changes.Receipt {
	f.t.Helper()
	g := settings.LoadAccess(f.home, f.workspace)
	if err := (call{binding: binding{ctx: f.c.ctx, clients: f.c, queue: f.q}, grants: g}).aimQueue(); err != nil {
		f.t.Fatal(err)
	}
	f.q.inspect = func(s changes.Spec) (changes.Prepared, error) {
		return changes.Prepared{Preview: testPreview(s), Accepted: func() string { return changes.Digest(s) },
			Observe: func(context.Context) changes.WorkloadState { return changes.Ready }, Apply: func() error { f.writes++; return nil }}, nil
	}
	raw, err := f.q.handle([]string{"changes", "propose", text}, f.j)
	var r changes.Receipt
	if err != nil || json.Unmarshal(raw, &r) != nil || r.State != "pending" {
		f.t.Fatal(err, string(raw))
	}
	return r
}

func TestOneSessionServesReadsAndProposals(t *testing.T) {
	f := newSessionFixture(t, "changes.ecs")
	for _, line := range []string{"aws ecs list-clusters", "aws ecs describe-services --cluster demo --services api", "changes scope"} {
		if err := f.ask(line); err != nil {
			t.Fatal(line, err)
		}
	}
	if err := f.ask("aws ecs update-service --cluster demo --service api --desired-count 3"); !errors.Is(err, policy.ErrDenied) {
		t.Fatal("direct write", err)
	}
	r := f.propose("ecs api desired=3\necs worker restart")
	decideForTest(t, f.q, r.ID, "approve")
	f.q.poll(context.Background())
	if got, err := f.q.receipt(r.ID); err != nil || got.State != "applied" || f.writes != 2 {
		t.Fatal(got, err)
	}
	if err := f.j.Close(false); err != nil {
		t.Fatal(err)
	}
	report := testfixture.Sessions(t, f.home)
	if len(report.Sessions) != 1 || report.Sessions[0].Blocked != 1 || report.Sessions[0].Writes != 2 || !strings.Contains(report.Text(), "…0000 eu-central-1 with proposals") {
		t.Fatal(report.Text())
	}
	// The recorded plan is recoverable without the session.
	p, lock, err := lockRecovery(f.home, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if e, err := recordedChange(f.j.File.Name(), p); err != nil || e.Receipt.State != "applied" {
		t.Fatal(err)
	}
}

func TestSwitchesApplyToRunningSession(t *testing.T) {
	f := newSessionFixture(t)
	const list = "aws ecs list-clusters"
	err := f.ask(list)
	if !errors.Is(err, policy.ErrDenied) || !strings.Contains(err.Error(), "permit access") || f.j.TakeAccessChange() {
		t.Fatal(err)
	}
	f.on("aws")
	if err := f.ask(list); err != nil || !f.j.TakeAccessChange() || f.j.TakeAccessChange() {
		t.Fatal("missing one notice after access changed", err)
	}
	f.off("aws.ecs.list-services")
	if err := f.ask("aws ecs list-services --cluster demo"); policy.Code(err) != "scope" || !strings.Contains(err.Error(), "disabled by the operator") {
		t.Fatal(err)
	}
	f.off("aws")
	if err := f.ask(list); !errors.Is(err, policy.ErrDenied) {
		t.Fatal(err)
	}
	f.on("aws")
	if err := f.ask(list); err != nil {
		t.Fatal(err)
	}
	if err := f.j.Close(false); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(f.j.File.Name())
	if err != nil || bytes.Count(raw, []byte(`"kind":"access"`)) != 4 {
		t.Fatal(err, string(raw))
	}
	report, err := audit.ReadActivity(f.home, time.Now().Add(-time.Hour), true)
	if err != nil || strings.Count(report.Text(), "access changed") != 4 || !strings.Contains(report.Text(), "allow ecs list-clusters") {
		t.Fatal(err, report.Text())
	}
	// A decision must match the rules in force at that point, not any other.
	events := bytes.SplitAfter(raw, []byte("\n"))
	events = slices.DeleteFunc(events, func(line []byte) bool { return bytes.Contains(line, []byte(`"kind":"access"`)) })
	if err := os.WriteFile(f.j.File.Name(), bytes.Join(events, nil), 0600); err != nil {
		t.Fatal(err)
	}
	if report, err := audit.ReadActivity(f.home, time.Now().Add(-time.Hour), true); err == nil && strings.Contains(report.Text(), "allow ecs list-clusters") {
		t.Fatal("accepted decisions without their access change", report.Text())
	}
}

func TestAccessChangeMustBeRecorded(t *testing.T) {
	f := newSessionFixture(t)
	f.on("aws")
	if err := f.j.File.Close(); err != nil {
		t.Fatal(err)
	}
	f.read = func(...string) ([]byte, error) { t.Error("read without a record"); return nil, nil }
	if err := f.ask("aws ecs list-clusters"); !errors.Is(err, audit.ErrHistory) {
		t.Fatal(err)
	}
}

func TestProposalsOffCancelsOnlyPending(t *testing.T) {
	f := newSessionFixture(t, "changes.ecs")
	pending := f.propose("ecs api desired=3")
	// An approval that has not started yet also loses.
	decideForTest(t, f.q, pending.ID, "approve")
	f.off("changes.ecs")
	f.q.poll(context.Background())
	if got, _ := f.q.receipt(pending.ID); got.State != "cancelled" || f.writes != 0 {
		t.Fatal(got, f.writes)
	}
	if err := f.ask("changes status " + pending.ID); err != nil {
		t.Fatal("agent cannot learn the outcome", err)
	}
	if _, err := f.q.handle([]string{"changes", "propose", "ecs api restart"}, f.j); !errors.Is(err, policy.ErrDenied) {
		t.Fatal(err)
	}

	f.on("changes.ecs")
	started := f.propose("ecs api desired=4\necs worker desired=4")
	inspect := f.q.inspect
	f.q.inspect = func(s changes.Spec) (changes.Prepared, error) {
		x, err := inspect(s)
		run := x.Apply
		x.Apply = func() error {
			if s.Name == "api" {
				f.off("changes.ecs", "aws")
			}
			return run()
		}
		return x, err
	}
	decideForTest(t, f.q, started.ID, "approve")
	f.q.poll(context.Background())
	if got, _ := f.q.receipt(started.ID); got.State != "applied" || f.writes != 2 {
		t.Fatal("stopped an approved plan halfway", got, f.writes)
	}
}

func TestUnrelatedSwitchKeepsPlanCurrent(t *testing.T) {
	f := newSessionFixture(t, "changes.ecs")
	want, err := settings.LoadAccess(f.home, f.workspace).AWS.ForChanges("demo")
	if err != nil || !f.q.currentECS(want) {
		t.Fatal(err)
	}
	f.off("aws.iam.list-roles")
	f.on("aws.iam.list-roles")
	if !f.q.currentECS(want) {
		t.Fatal("unrelated rule made the plan stale")
	}
	want.Region = "us-east-1"
	if f.q.currentECS(want) {
		t.Fatal("accepted another region")
	}
}

func TestBannerStatesAccess(t *testing.T) {
	f := newSessionFixture(t, "changes.ecs")
	if text := Banner(settings.LoadAccess(f.home, f.workspace)); !strings.Contains(text, "AWS …0000 eu-central-1 · change proposals") {
		t.Fatal(text)
	}
	f.off("aws")
	if text := Banner(settings.LoadAccess(f.home, f.workspace)); !strings.Contains(text, "no access") {
		t.Fatal(text)
	}
}
