package changes

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
)

const sampleRequest = "rq-abcdefghijklmnopqrst"
const sampleSet = "cs-abcdefghijklmnop"

func event(state string, step int) Event {
	e := Event{ID: sampleSet, Digest: Digest("plan"), State: state, Step: step}
	if step != 0 {
		e.Target = []string{"ecs one", "ecs two", "ecs three"}[step-1]
		e.Action = "scale"
		if state == "waiting" {
			e.Scale = &Scale{Before: 1, After: 2}
		}
		if state == "verifying" || state == "applied" || state == "checking_restore" {
			e.Accepted = Digest(e.Target)
		}
	}
	return e
}

func advance(t *testing.T, p Progress, events ...Event) Progress {
	t.Helper()
	for _, e := range events {
		next, err := p.Advance(sampleRequest, e)
		if err != nil {
			t.Fatalf("%s -> %+v: %v", p.Receipt.State, e, err)
		}
		p = next
	}
	return p
}

func reject(t *testing.T, p Progress, e Event) {
	t.Helper()
	if _, err := p.Advance(sampleRequest, e); !errors.Is(err, ErrTransition) {
		t.Fatalf("accepted %+v from %+v", e, p.Receipt)
	}
}

func TestProgressRequiresApprovalAndExactIdentity(t *testing.T) {
	pending := advance(t, Progress{}, event("pending", 0), event("waiting", 1), event("waiting", 2))
	reject(t, pending, event("applying", 1))
	wrong := event("approved", 0)
	wrong.Digest = Digest("another plan")
	reject(t, pending, wrong)
	if _, err := pending.Advance("rq-bbcdefghijklmnopqrst", event("approved", 0)); err == nil {
		t.Fatal("cross-request approval")
	}
	p := advance(t, pending, event("approved", 0))
	reject(t, p, event("applying", 2))
	reject(t, p, event("applied", 1))
	p = advance(t, p, event("applying", 1), event("verifying", 1))
	if pending.Receipt.Results[0].State != "waiting" || pending.Approved {
		t.Fatal("mutated previous state")
	}
	wrong = event("applied", 1)
	wrong.Accepted = Digest("another deployment")
	reject(t, p, wrong)
	reject(t, p, event("applying", 2))
	crash := p.Interrupted()
	if crash.Receipt.State != "interrupted" || crash.Receipt.Results[0].State != "verify_unknown" || crash.Candidate(0, false) || !crash.Candidate(0, true) || crash.Candidate(1, true) {
		t.Fatal(crash.Receipt)
	}
}

func TestRecoveryRequiresReverseOrderAndStopsOnUncertainty(t *testing.T) {
	p := advance(t, Progress{}, event("pending", 0), event("waiting", 1), event("waiting", 2), event("waiting", 3), event("approved", 0))
	for _, step := range []int{1, 2} {
		p = advance(t, p, event("applying", step), event("verifying", step), event("applied", step))
	}
	p = advance(t, p, event("applying", 3))
	uncertain := advance(t, p, event("unconfirmed", 3))
	reject(t, uncertain, event("rolling_back", 0))
	recovering := advance(t, p, event("denied", 3), event("rolling_back", 0))
	reject(t, recovering, event("rolling_back", 1))
	recovering = advance(t, recovering, event("rolling_back", 2))
	reject(t, recovering, event("rolling_back", 2))
	reject(t, recovering, event("rolling_back", 1))
	lost := advance(t, recovering, event("rollback_unconfirmed", 2))
	reject(t, lost, event("rolling_back", 1))
	reject(t, lost, event("rolled_back", 0))
	recovering = advance(t, recovering, event("checking_restore", 2), event("rolled_back", 2), event("rolling_back", 1), event("checking_restore", 1), event("rolled_back", 1), event("rolled_back", 0))
	if recovering.Candidate(0, true) || recovering.Candidate(1, true) || recovering.Candidate(2, true) {
		t.Fatal("restored target still eligible")
	}
}

func TestPlanBindsZeroConfirmationAndStrategy(t *testing.T) {
	scope := aws.Scope{Account: "000000000000", Profile: "test", Region: "us-east-1", Cluster: "demo", RoleID: "AROA12345678901234567"}
	specs, err := ParseProposal("ecs one desired=3\necs two desired=0")
	if err != nil {
		t.Fatal(err)
	}
	p := Plan{ID: sampleSet, Workspace: "/tmp/work", Agent: "sh", Session: "session-123.jsonl", ECS: scope, AccessDigest: Digest("session"), Created: time.Unix(1, 0).UTC()}
	for i, s := range specs {
		p.Steps = append(p.Steps, Preview{Spec: s, Before: i, State: Digest(s.Name), Target: Digest(s), Primary: Digest("primary")})
	}
	p.Bind(sampleRequest)
	d := Decision{Schema: PlanSchema, ID: p.ID, Digest: Digest(p), Choice: "approve"}
	want := []Confirmation{{Target: "ecs one", Direction: "rollback"}, {Target: "ecs two", Direction: "apply"}}
	if !p.Valid() || !slices.Equal(p.ZeroTargets(nil), want) || p.Authorizes(d) {
		t.Fatal("missing confirmation")
	}
	d.ConfirmedZero = want[:1]
	if p.Authorizes(d) {
		t.Fatal("partial confirmation")
	}
	d.ConfirmedZero = want
	if !p.Authorizes(d) {
		t.Fatal("valid plan refused")
	}
	if got := p.ZeroTargets(RollbackReview{0: "inspected", 1: "inspected"}); !slices.Equal(got, want[:1]) {
		t.Fatal(got)
	}
	unbound := p
	unbound.AccessDigest = ""
	if unbound.Valid() {
		t.Fatal("accepted a plan without the rules of its session")
	}
	p.Strategies[0].Revision++
	d.Digest = Digest(p)
	if p.Valid() || p.Authorizes(d) {
		t.Fatal("superseded strategy approved")
	}
	p.Bind(sampleRequest)
	p.PolicyDigest = strings.Repeat("a", 64)
	d.Digest = Digest(p)
	if p.Authorizes(d) {
		t.Fatal("policy digest mismatch accepted")
	}
}

func TestReplayRequiresZeroConfirmationForEachTarget(t *testing.T) {
	step := event("waiting", 1)
	step.Scale.Before = 0
	step.Zero = "rollback"
	p := advance(t, Progress{}, event("pending", 0), step)
	a := event("approved", 0)
	reject(t, p, a)
	a.ConfirmedZero = []Confirmation{{Target: step.Target, Direction: "apply"}}
	reject(t, p, a)
	a.ConfirmedZero[0].Direction = "rollback"
	advance(t, p, a)
}
