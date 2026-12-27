package broker

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
)

type queuedChange struct {
	plan          changes.Plan
	key           string
	target        *changeTarget
	confirmedZero []changes.Confirmation
	changes.Progress
}

type changeQueue struct {
	home             string
	j                *audit.Journal
	workspace, agent string
	*changeTarget    // for new proposals
	handle           requestHandler
	// allowed reports whether the operator still permits this pending plan.
	allowed           func(changes.Plan) bool
	timeout, interval time.Duration
	// The broker serializes agent submissions. A separate worker consumes
	// human decisions so that approval and execution don't block reads.
	mu      sync.Mutex
	entries []*queuedChange
}

func (q *changeQueue) used() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.entries) > 0
}

func (q *changeQueue) receipt(id string) (*changes.Receipt, error) {
	q.mu.Lock()
	for _, e := range q.entries {
		if e.plan.ID == id {
			r := e.Receipt
			r.Results = slices.Clone(r.Results)
			q.mu.Unlock()
			// A separate host process may have performed a manual recovery.
			if changes.RecoverableState(r.State) {
				if current, err := recordedChange(q.j.File.Name(), e.plan); err == nil && current.Manual != "" {
					r = current.Receipt
				}
			}
			r.Guidance = changes.Guidance(r.State)
			return &r, nil
		}
	}
	q.mu.Unlock()
	return nil, policy.ScopeError("Change set outside this session")
}

func (q *changeQueue) existing(key string) (string, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := 0
	for _, e := range q.entries {
		state := e.Receipt.State
		if e.key == key && !slices.Contains([]string{"stale", "revise", "failed"}, state) {
			return e.plan.ID, nil
		}
		if state == "pending" || state == "approved" || state == "rolling_back" {
			n++
		}
	}
	if len(q.entries) >= 32 || n >= 4 {
		return "", policy.Denied("Change set limit reached. Finish pending reviews or start a fresh session")
	}
	return "", nil
}

func (q *changeQueue) propose(ctx context.Context, specs []changes.Spec, t *audit.Trace) (*changes.Receipt, error) {
	if q.j == nil {
		return nil, audit.ErrHistory
	}
	key := changes.Digest([]any{specs, q.scopeDigest()})
	if id, err := q.existing(key); err != nil {
		return nil, err
	} else if id != "" {
		return q.receipt(id)
	}
	p := changes.Plan{Workspace: q.workspace, Agent: q.agent, Kube: q.kube, ECS: q.ecs, AccessDigest: t.PolicyDigest()}
	p.ID = "cs-" + strings.ToLower(rand.Text()[:16])
	p.Session = filepath.Base(q.j.File.Name())
	p.Created = time.Now().UTC()

	for i, s := range specs {
		if ctx.Err() != nil || time.Since(p.Created) > 2*time.Minute {
			return nil, ipc.ErrUnavailable
		}
		var x changes.Prepared
		err := t.Call(s.Inspection(), func() error {
			var err error
			x, err = q.inspect(s, p.Created)
			return err
		})
		if err != nil {
			return nil, fmt.Errorf("Step %d · %w", i+1, err)
		}
		p.Steps = append(p.Steps, x.Preview)
	}
	p.Bind(t.ID)
	if ctx.Err() != nil || !p.Valid() {
		return nil, changes.ErrChangeState
	}
	e := &queuedChange{plan: p, key: key, target: q.changeTarget}
	if err := q.update(e, -1, "pending"); err != nil {
		return nil, err
	}
	for i := range p.Steps {
		if err := q.update(e, i, "waiting"); err != nil {
			return nil, err
		}
	}
	if err := settings.PublishPlan(q.home, p); err != nil {
		if recordErr := q.update(e, -1, "failed"); recordErr != nil {
			return nil, recordErr
		}
		return nil, errors.New("Could not publish the change set for host review")
	}
	q.mu.Lock()
	q.entries = append(q.entries, e)
	q.mu.Unlock()
	return q.receipt(p.ID)
}

func (q *changeQueue) update(e *queuedChange, index int, state string) error {
	return q.record(e, index, state, "")
}

// The event is validated before it is made durable. The UI only sees the
// advanced receipt after the corresponding append succeeds.
func (q *changeQueue) record(e *queuedChange, index int, state, accepted string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	a := changes.Event{ID: e.plan.ID, Digest: e.Digest, State: state, Manual: e.Manual, Accepted: accepted}
	if index < 0 && (state == "approved" || state == "rolling_back" && e.Manual != "") {
		a.ConfirmedZero = e.confirmedZero
	}
	if state == "pending" {
		a.Digest = changes.Digest(e.plan)
	}
	if index >= 0 {
		step := e.plan.Steps[index]
		a.Step = index + 1
		a.Target, a.Action = step.Spec.Target(), step.Spec.Action()
		a.Zero = step.ZeroDirection(false)
		if state == "waiting" {
			a.Scale = step.Scale()
		}
		if state == "applied" {
			a.Accepted = e.Accepted[index]
		}
	}
	next, err := e.Advance(e.plan.Request, a)
	if err == nil {
		err = q.j.Append(audit.Event{Kind: "change", Request: e.plan.Request, Change: &a})
	}
	if err == nil {
		e.Progress = next
		return nil
	}
	// Failed persistence must stop the worker. Never invite a retry when
	// dispatch or verification may already have reached the provider.
	if index < 0 {
		e.Receipt.State = "failed"
		for i, r := range e.Receipt.Results {
			if e.Accepted[i] != "" || r.State == "unconfirmed" {
				e.Receipt.State = "unconfirmed"
			}
		}
	} else if index < len(e.Receipt.Results) {
		r := &e.Receipt.Results[index]
		switch {
		case changes.RollbackState(state):
			r.Rollback = "rollback_unconfirmed"
		case state == "skipped":
			r.State = state
		case state == "verifying" || state == "applied" || state == "unconfirmed" || e.Accepted[index] != "":
			r.State = "unconfirmed"
		default:
			r.State = "failed"
		}
	}
	return err
}

func (q *changeQueue) finish(e *queuedChange, state, feedback string) {
	var skipped []int
	q.mu.Lock()
	for i, v := range e.Receipt.Results {
		if v.State == "waiting" {
			skipped = append(skipped, i)
		}
	}
	e.Receipt.Feedback = feedback
	q.mu.Unlock()
	for _, i := range skipped {
		q.update(e, i, "skipped")
	}
	q.update(e, -1, state)
	for _, kind := range []string{"change", "decision"} {
		if path, err := settings.GrantFile(q.home, kind, e.plan.ID); err == nil {
			_ = os.Remove(path)
		}
	}
}

func (q *changeQueue) watch(ctx context.Context) {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			q.poll(ctx)
		}
	}
}

func (q *changeQueue) pending() []*queuedChange {
	q.mu.Lock()
	defer q.mu.Unlock()
	var out []*queuedChange
	for _, e := range q.entries {
		if e.Receipt.State == "pending" {
			out = append(out, e)
		}
	}
	return out
}

// Only the session's single worker calls poll. Never look for decisions
// in the agent-writable request directory or accept them in broker arguments.
func (q *changeQueue) poll(ctx context.Context) {
	for _, e := range q.pending() {
		if ctx.Err() != nil {
			return
		}
		// Checked before the decision, so switching proposals off always wins
		// over an approval that has not started yet.
		if q.allowed != nil && !q.allowed(e.plan) {
			q.finish(e, "cancelled", "")
			continue
		}
		path, err := settings.GrantFile(q.home, "decision", e.plan.ID)
		if err != nil {
			q.finish(e, "failed", "")
			continue
		}
		if _, err = os.Lstat(path); os.IsNotExist(err) {
			continue
		}
		d, decisionErr := settings.ReadDecision(q.home, e.plan.ID)
		review, planErr := settings.ReadPlan(q.home, e.plan.ID)
		if err != nil || decisionErr != nil || planErr != nil || !e.plan.Authorizes(d) || changes.Digest(review) != e.Digest {
			q.finish(e, "failed", "")
			continue
		}
		switch d.Choice {
		case "approve":
			e.confirmedZero = d.ConfirmedZero
			q.apply(ctx, e)
		case "reject":
			q.finish(e, "rejected", d.Feedback)
		case "revise":
			q.finish(e, "revise", d.Feedback)
		}
	}
}
