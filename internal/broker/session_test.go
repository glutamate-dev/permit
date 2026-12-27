package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/broker/internal/kubectl"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

// sessionFixture is a real session on real saved switches. Only the host
// CLIs behind it are replaced.
type sessionFixture struct {
	*gitFixture
	q      *changeQueue
	c      *clients
	writes int
}

func newSessionFixture(t *testing.T, on ...string) *sessionFixture {
	t.Helper()
	f := &sessionFixture{gitFixture: newGitFixture(t, false)}
	s := testfixture.Scope
	s.RoleID = "AROA12345678901234567"
	if _, err := settings.Checkout(f.home, f.workspace, &s); err != nil {
		t.Fatal(err)
	}
	k := testfixture.Kube(f.home)
	db := testfixture.Redshift(t)
	if err := errors.Join(settings.SaveKube(f.home, k), settings.SaveDatabase(f.home, db)); err != nil {
		t.Fatal(err)
	}
	f.on(append([]string{"aws"}, on...)...)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	saved, err := settings.LoadKube(f.home, k.Name)
	if err != nil {
		t.Fatal(err)
	}
	read := func(args ...string) ([]byte, error) {
		if args[0] == "sts" {
			return []byte(testfixture.STS), nil
		}
		return testfixture.Read(args...)
	}
	b := AWS{s, read}
	f.c = &clients{ctx: ctx, home: f.home, cwd: f.workspace, exchange: f.s.exchange, aws: fixedAWS(&b),
		kube: &kubectl.Session{Grant: saved, Home: f.home, Read: func(context.Context, string) ([]byte, error) { return []byte(testfixture.Pod), nil }}}
	load := func() access.Grants { return settings.LoadAccess(f.home, f.workspace) }
	if f.j, err = audit.OpenSession(f.home, f.workspace, audit.SessionInfo{Provider: "session", Agent: "sh", Effective: audit.Evidence(load().Rules("session"))}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.j.File.Close() })
	f.q = connect(f.c, "sh", load, f.j)
	f.handle = f.q.handle
	return f
}

func (f *sessionFixture) on(ids ...string) {
	f.t.Helper()
	if err := settings.SwitchOn(f.home, f.workspace, ids, settings.Choice{}); err != nil {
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
	_, err := f.handle(strings.Fields(line), f.j)
	return err
}

// Replace provider inspection and writes, but keep the reviewed scope.
func (f *sessionFixture) propose(text string) changes.Receipt {
	f.t.Helper()
	g := settings.LoadAccess(f.home, f.workspace)
	g.ChangeStatus = f.q.used()
	call := call{binding: binding{ctx: f.c.ctx, clients: f.c, queue: f.q}, grants: g}
	if err := call.aimQueue(); err != nil {
		f.t.Fatal(err)
	}
	f.q.inspect = func(s changes.Spec, _ time.Time) (changes.Prepared, error) {
		step := changes.Preview{Spec: s, Before: 2, State: changes.Digest(s.Name), Target: changes.Digest(s)}
		if s.Platform == "ecs" {
			step.Current, step.Primary = "worker:6", changes.Digest("old")
		}
		return changes.Prepared{Preview: step, Accepted: func() string { return changes.Digest(s) },
			Observe: func(context.Context) changes.WorkloadState { return changes.Ready }, Apply: func() error { f.writes++; return nil }}, nil
	}
	raw, err := f.handle([]string{"changes", "propose", text}, f.j)
	var r changes.Receipt
	if err != nil || json.Unmarshal(raw, &r) != nil || r.State != "pending" {
		f.t.Fatal(err, string(raw))
	}
	return r
}

func TestOneSessionServesEveryProvider(t *testing.T) {
	f := newSessionFixture(t, "kube", "redshift", "git", "changes.kube", "changes.ecs")
	for _, line := range []string{"aws ecs list-clusters", "kubectl get pods/api-1", "redshift scope"} {
		if err := f.ask(line); err != nil {
			t.Fatal(line, err)
		}
	}
	// The AWS service and the database provider share a name. Both reach
	// their own client.
	if err := f.ask("aws redshift describe-clusters"); err == nil || errors.Is(err, policy.ErrDenied) {
		t.Fatal(err)
	}
	if _, err := f.handle([]string{"redshift", "query", "select count(*) from reports.orders"}, f.j); err == nil || errors.Is(err, policy.ErrDenied) {
		t.Fatal("query was not dispatched", err)
	}
	if err := f.ask("kubectl logs api-1"); !errors.Is(err, policy.ErrDenied) {
		t.Fatal("logs need their own switch", err)
	}
	f.git(f.workspace, "switch", "-qc", "agent/topic")
	f.commit("topic")
	f.mustClient("push", "origin", "HEAD")
	if f.tip("agent/topic") == "" {
		t.Fatal("push did not arrive")
	}
	r := f.propose("kube api replicas=3\necs worker restart")
	decideForTest(t, f.q, r.ID, "approve")
	f.q.poll(context.Background())
	if got, err := f.q.receipt(r.ID); err != nil || got.State != "applied" || f.writes != 2 {
		t.Fatal(got, err)
	}
	if err := f.j.Close(false); err != nil {
		t.Fatal(err)
	}
	report := testfixture.Sessions(t, f.home)
	i := len(report.Sessions) - 1
	for i >= 0 && report.Sessions[i].Provider != "session" {
		i--
	}
	if i < 0 || report.Sessions[i].Blocked != 1 || report.Sessions[i].Writes < 2 || !strings.Contains(report.Text(), "AWS + Kubernetes + Redshift + Git + Proposals") {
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
	const get = "kubectl get pods/api-1"
	err := f.ask(get)
	if !errors.Is(err, policy.ErrDenied) || !strings.Contains(err.Error(), "permit access") || f.j.TakeAccessChange() {
		t.Fatal(err)
	}
	f.on("kube")
	if err := f.ask(get); err != nil || !f.j.TakeAccessChange() || f.j.TakeAccessChange() {
		t.Fatal("missing one notice after access changed", err)
	}
	f.off("aws.ecs.list-clusters")
	if err := f.ask("aws ecs list-clusters"); policy.Code(err) != "scope" || !strings.Contains(err.Error(), "disabled by the operator") {
		t.Fatal(err)
	}
	f.off("kube")
	if err := f.ask(get); !errors.Is(err, policy.ErrDenied) {
		t.Fatal(err)
	}
	f.on("kube")
	if err := f.ask(get); err != nil {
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
	if err != nil || strings.Count(report.Text(), "access changed") != 4 {
		t.Fatal(err, report.Text())
	}
	// A decision must match the rules in force at that point, not any other.
	events := bytes.SplitAfter(raw, []byte("\n"))
	events = slices.DeleteFunc(events, func(line []byte) bool { return bytes.Contains(line, []byte(`"kind":"access"`)) })
	if err := os.WriteFile(f.j.File.Name(), bytes.Join(events, nil), 0600); err != nil {
		t.Fatal(err)
	}
	if report, err := audit.ReadActivity(f.home, time.Now().Add(-time.Hour), true); err == nil && strings.Contains(report.Text(), "kube get") {
		t.Fatal("accepted decisions without their access change", report.Text())
	}
}

func TestAccessChangeMustBeRecorded(t *testing.T) {
	f := newSessionFixture(t)
	f.on("kube")
	if err := f.j.File.Close(); err != nil {
		t.Fatal(err)
	}
	f.c.kube.Read = func(context.Context, string) ([]byte, error) { t.Error("read without a record"); return nil, nil }
	if err := f.ask("kubectl get pods/api-1"); !errors.Is(err, audit.ErrHistory) {
		t.Fatal(err)
	}
}

func TestProposalsOffCancelsOnlyPending(t *testing.T) {
	f := newSessionFixture(t, "changes.kube")
	pending := f.propose("kube api replicas=3")
	// An approval that has not started yet also loses.
	decideForTest(t, f.q, pending.ID, "approve")
	f.off("changes.kube")
	f.q.poll(context.Background())
	if got, _ := f.q.receipt(pending.ID); got.State != "cancelled" || f.writes != 0 {
		t.Fatal(got, f.writes)
	}
	if err := f.ask("changes status " + pending.ID); err != nil {
		t.Fatal("agent cannot learn the outcome", err)
	}
	if _, err := f.handle([]string{"changes", "propose", "kube api restart"}, f.j); !errors.Is(err, policy.ErrDenied) {
		t.Fatal(err)
	}

	f.on("changes.kube")
	started := f.propose("kube api replicas=4\nkube worker replicas=4")
	apply := f.q.inspect
	f.q.inspect = func(s changes.Spec, at time.Time) (changes.Prepared, error) {
		x, err := apply(s, at)
		run := x.Apply
		x.Apply = func() error {
			if s.Name == "api" {
				f.off("changes.kube", "kube")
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

func TestPushStopsWhenSwitchedOffWhileSigning(t *testing.T) {
	f := newSessionFixture(t, "git")
	f.git(f.workspace, "switch", "-qc", "agent/topic")
	f.commit("topic")
	loads := 0
	load := func() access.Grants {
		// The first two loads authorize the client's lookup and the push.
		if loads++; loads == 3 {
			f.off("git.push")
		}
		return settings.LoadAccess(f.home, f.workspace)
	}
	f.handle = connect(f.c, "sh", load, f.j).handle
	if _, err := f.client("push", "origin", "HEAD"); policy.Code(err) != "scope" || f.tip("agent/topic") != "" {
		t.Fatal(err, loads)
	}
	if _, err := f.client("fetch"); err != nil {
		t.Fatal("fetch has its own rule", err)
	}
}

func TestLateKubeGrantNeedsProtectedFiles(t *testing.T) {
	home, cwd := testfixture.PhysicalDir(t), testfixture.PhysicalDir(t)
	config, _, calls := localKubeAPI(t, home)
	g := testfixture.Kube(home)
	g.ConfigFiles, g.Fingerprint = []string{config}, ""
	ctx := context.Background()
	k, err := kubectl.Open(ctx, home, cwd, g)
	if err != nil {
		t.Fatal(err)
	}
	// The active kubeconfig is always protected. This one is not active.
	t.Setenv("KUBECONFIG", "")
	c := &clients{ctx: ctx, home: home, cwd: cwd, protected: grantPaths(ctx, home, cwd)}
	if _, err := c.kubeFor(k.Grant); policy.Code(err) != "scope" || !strings.Contains(err.Error(), "new session") || calls.Load() != 0 {
		t.Fatal(err)
	}
	// Once saved, the next session protects the files.
	if err := settings.SaveKube(home, k.Grant); err != nil {
		t.Fatal(err)
	}
	c.protected = grantPaths(ctx, home, cwd)
	if _, err := c.kubeFor(k.Grant); err != nil {
		t.Fatal(err)
	}
}

func TestBannerAndRisk(t *testing.T) {
	f := newSessionFixture(t, "redshift")
	load := func() access.Grants { return settings.LoadAccess(f.home, f.workspace) }
	if CombinedRisk(load(), "codex") != "" || CombinedRisk(load(), "claude") == "" {
		t.Fatal("database risk")
	}
	f.on("git")
	if text := Banner(load(), "codex"); !strings.Contains(text, "Warning") || !strings.Contains(text, "redshift analytics") || !strings.Contains(text, "Git main") {
		t.Fatal(text)
	}
	f.off("git.push")
	if CombinedRisk(load(), "codex") != "" {
		t.Fatal("push is off")
	}
	if !strings.Contains(Banner(access.Grants{}, "sh"), "no access") {
		t.Fatal("empty banner")
	}
	if err := SaveGrant("other", f.home, f.workspace, "x", nil, io.Discard); err == nil {
		t.Fatal("unknown grant kind")
	}
}

// testdata was written by the last build with separate change sessions.
func TestRecoveryRecordFromChangeSession(t *testing.T) {
	home := testfixture.PhysicalDir(t)
	dir, err := audit.Dir(home, true)
	if err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir("testdata")
	if err != nil || len(files) != 2 {
		t.Fatal(files, err)
	}
	var id string
	for _, f := range files {
		raw, err := os.ReadFile("testdata/" + f.Name())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir+"/"+f.Name(), raw, 0600); err != nil {
			t.Fatal(err)
		}
		if m := audit.RecoveryName.FindStringSubmatch(f.Name()); m != nil {
			id = m[2]
		}
	}
	p, lock, err := lockRecovery(home, id)
	if err != nil || p.AccessDigest != "" {
		t.Fatal(err)
	}
	defer lock.Close()
	e, err := recordedChange(dir+"/"+p.Session, p)
	if err != nil || e.Receipt.State != "applied" || !e.Candidate(0, true) {
		t.Fatal("old record is no longer recoverable", err)
	}
}
