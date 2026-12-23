package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

var changeID = regexp.MustCompile(`^cs-[a-z2-7]{16}$`)

type changeKubeScope struct {
	Grant, Context, Namespace, Fingerprint string
	Created                                time.Time
}

// This immutable preview is published for review only. The broker executes
// from its in-memory copy, never from a path supplied by a client.
type changePlan struct {
	ID, Session, Agent, Workspace string
	Created                       time.Time
	LegacyExpiry                  time.Time        `json:"Expires,omitzero"` // Preserve the digest of retained records from older versions.
	Kube                          *changeKubeScope `json:",omitempty"`
	ECS                           *scope           `json:",omitempty"`
	Steps                         []changePreview
	AutoRollback                  bool
	VerifyReady                   bool `json:",omitempty"`
}

type changeDecision struct {
	ID, Digest, Choice, Feedback string
	ConfirmedZero                bool `json:",omitempty"`
}

type changeResult struct {
	Target   string `json:"target"`
	State    string `json:"state"`
	Rollback string `json:"rollback,omitempty"`
}

type changeReceipt struct {
	ID       string         `json:"id"`
	State    string         `json:"state"`
	Results  []changeResult `json:"steps"`
	Feedback string         `json:"feedback,omitempty"`
	Guidance string         `json:"guidance,omitempty"`
}

type queuedChange struct {
	plan        changePlan
	digest, key string
	receipt     changeReceipt
	accepted    [maxChangeSteps]string
	manual      string
}

type changeQueue struct {
	home              string
	j                 *journal
	base              changePlan
	handle            requestHandler
	inspect           func(changeSpec, time.Time) (inspectedChange, error)
	restore           func(restoration, time.Time) (inspectedChange, error)
	timeout, interval time.Duration
	// The broker serializes agent submissions. A separate worker consumes
	// human decisions so that approval and execution don't block reads.
	mu      sync.Mutex
	entries []*queuedChange
}

func (q *changeQueue) receipt(id string) ([]byte, error) {
	q.mu.Lock()
	for _, e := range q.entries {
		if e.plan.ID == id {
			r := e.receipt
			r.Results = slices.Clone(r.Results)
			q.mu.Unlock()
			// A separate host process may have performed a manual recovery.
			if recoverableState(r.State) {
				if current, err := recordedChange(q.j.file.Name(), e.plan); err == nil && current.manual != "" {
					r = current.receipt
				}
			}
			r.Guidance = changeGuidance(r.State)
			return json.Marshal(r)
		}
	}
	q.mu.Unlock()
	return nil, scopeError("Change set outside this session")
}

func (q *changeQueue) existing(key string) (string, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := 0
	for _, e := range q.entries {
		state := e.receipt.State
		if e.key == key && !slices.Contains([]string{"stale", "revise", "failed"}, state) {
			return e.plan.ID, nil
		}
		if state == "pending" || state == "approved" || state == "rolling_back" {
			n++
		}
	}
	if len(q.entries) >= 32 || n >= 4 {
		return "", policyError("Change set limit reached. Finish pending reviews or start a fresh session")
	}
	return "", nil
}

func (q *changeQueue) propose(ctx context.Context, specs []changeSpec) ([]byte, error) {
	if q.j == nil {
		return nil, errHistory
	}
	key := changeDigest(specs)
	if id, err := q.existing(key); err != nil {
		return nil, err
	} else if id != "" {
		return q.receipt(id)
	}
	p := q.base
	p.ID = "cs-" + strings.ToLower(rand.Text()[:16])
	p.Session = filepath.Base(q.j.file.Name())
	p.Created = time.Now().UTC()
	r := changeReceipt{ID: p.ID, State: "pending"}
	for i, s := range specs {
		if ctx.Err() != nil || time.Since(p.Created) > 2*time.Minute {
			return nil, unavailable
		}
		x, err := q.inspect(s, p.Created)
		if err != nil {
			return nil, fmt.Errorf("Step %d · %w", i+1, err)
		}
		p.Steps = append(p.Steps, x.preview)
		r.Results = append(r.Results, changeResult{Target: s.target(), State: "waiting"})
	}
	if ctx.Err() != nil || !p.valid() {
		return nil, errChangeState
	}
	e := &queuedChange{plan: p, key: key, digest: changeDigest(p), receipt: r}
	if err := q.audit(e, -1, "pending"); err != nil {
		return nil, err
	}
	for i := range p.Steps {
		if err := q.audit(e, i, "waiting"); err != nil {
			return nil, err
		}
	}
	if err := writeGrant(q.home, "change", p.ID, p); err != nil {
		if recordErr := q.audit(e, -1, "failed"); recordErr != nil {
			return nil, recordErr
		}
		return nil, errors.New("Could not publish the change set for host review")
	}
	q.mu.Lock()
	q.entries = append(q.entries, e)
	q.mu.Unlock()
	return q.receipt(p.ID)
}

func (q *changeQueue) audit(e *queuedChange, index int, state string) error {
	if q.j == nil {
		return errHistory
	}
	a := changeAudit{ID: e.plan.ID, Digest: e.digest, State: state, Manual: e.manual}
	if index >= 0 {
		s := e.plan.Steps[index].Spec
		a.Step = index + 1
		a.Target = s.target()
		a.Action = s.action()
		if state == "verifying" || state == "applied" {
			a.Accepted = e.accepted[index]
		}
	}
	return q.j.append(event{Kind: "change", Change: &a})
}

func (q *changeQueue) update(e *queuedChange, index int, state string) error {
	err := q.audit(e, index, state)
	q.mu.Lock()
	defer q.mu.Unlock()
	if index >= 0 && rollbackState(state) {
		if err != nil {
			state = "rollback_unconfirmed"
		}
		e.receipt.Results[index].Rollback = state
		return err
	}
	if err != nil {
		if state == "applied" || state == "unconfirmed" || state == "verifying" || index >= 0 && e.accepted[index] != "" {
			state = "unconfirmed"
		} else {
			state = "failed"
		}
	}
	if index < 0 {
		e.receipt.State = state
	} else {
		e.receipt.Results[index].State = state
	}
	return err
}

func (q *changeQueue) finish(e *queuedChange, state, feedback string) {
	var skipped []int
	q.mu.Lock()
	for i, v := range e.receipt.Results {
		if v.State == "waiting" {
			e.receipt.Results[i].State = "skipped"
			skipped = append(skipped, i)
		}
	}
	e.receipt.Feedback = feedback
	q.mu.Unlock()
	for _, i := range skipped {
		q.audit(e, i, "skipped")
	}
	if err := q.update(e, -1, state); err != nil {
		q.mu.Lock()
		// If sync failed after a write, never invite a retry.
		for i, v := range e.receipt.Results {
			if e.accepted[i] != "" || v.State == "unconfirmed" {
				e.receipt.State = "unconfirmed"
			}
		}
		q.mu.Unlock()
	}
	for _, kind := range []string{"change", "decision"} {
		if path, err := grantFile(q.home, kind, e.plan.ID); err == nil {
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
		if e.receipt.State == "pending" {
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
		path, err := grantFile(q.home, "decision", e.plan.ID)
		if err != nil {
			q.finish(e, "failed", "")
			continue
		}
		if _, err = os.Lstat(path); os.IsNotExist(err) {
			continue
		}
		var d changeDecision
		var review changePlan
		if err != nil || readGrant(q.home, "decision", e.plan.ID, &d) != nil || d.ID != e.plan.ID || d.Digest != e.digest ||
			readGrant(q.home, "change", e.plan.ID, &review) != nil || changeDigest(review) != e.digest || !d.valid() ||
			d.Choice == "approve" && d.ConfirmedZero != e.plan.requiresZero() {
			q.finish(e, "failed", "")
			continue
		}
		switch d.Choice {
		case "approve":
			q.apply(ctx, e)
		case "reject":
			q.finish(e, "rejected", d.Feedback)
		case "revise":
			q.finish(e, "revise", d.Feedback)
		}
	}
}

func (q *changeQueue) recheck(e *queuedChange, index int) (inspectedChange, error) {
	want := e.plan.Steps[index]
	actual, err := q.inspect(want.Spec, e.plan.Created)
	if err != nil {
		// The same operation already passed inspection. A changed family,
		// image repository or login is drift. An unreadable target is not
		// evidence that any of those preconditions changed.
		if errors.Is(err, errNoEffect) || errors.Is(err, errRoleChanged) || errors.Is(err, errKubeChanged) || requestCode(err) == "scope" {
			return inspectedChange{}, errDrift
		}
		return inspectedChange{}, err
	}
	if !actual.executable() {
		return inspectedChange{}, errChangeState
	}
	if changeDigest(actual.preview) != changeDigest(want) {
		return inspectedChange{}, errDrift
	}
	return actual, nil
}

// Recheck the entire set before changing anything, then refresh each
// individual precondition just before the write. There is no distributed
// transaction. Never issue another write when an outcome is uncertain.
func (q *changeQueue) apply(ctx context.Context, e *queuedChange) {
	if q.update(e, -1, "approved") != nil {
		q.finish(e, "failed", "")
		return
	}
	stop := func(i int, reason string) {
		if i > 0 {
			if (reason == "stale" || reason == "denied") && e.plan.AutoRollback && ctx.Err() == nil {
				reason = q.rollback(ctx, e, e.plan.Created, nil)
			} else {
				reason = "partial"
			}
		}
		q.finish(e, reason, "")
	}
	for i := range e.plan.Steps {
		if ctx.Err() != nil {
			stop(0, "cancelled")
			return
		}
		if _, err := q.recheck(e, i); err != nil {
			q.update(e, i, "stale")
			stop(0, "stale")
			return
		}
	}
	if err := retainRecovery(q.home, e.plan); err != nil {
		q.finish(e, "failed", "")
		return
	}
	for i := range e.plan.Steps {
		if ctx.Err() != nil {
			stop(i, "cancelled")
			return
		}
		step, err := q.recheck(e, i)
		if err != nil {
			reason := "blocked"
			if errors.Is(err, errDrift) {
				reason = "stale"
			}
			q.update(e, i, reason)
			stop(i, reason)
			return
		}
		if ctx.Err() != nil {
			stop(i, "cancelled")
			return
		}
		if q.update(e, i, "applying") != nil {
			stop(i, "failed")
			return
		}
		err = step.apply()
		if errors.Is(err, errChangeState) {
			q.update(e, i, "blocked")
			stop(i, "blocked")
			return
		}
		if errors.Is(err, errWriteRejected) {
			q.update(e, i, "denied")
			stop(i, "denied")
			return
		}
		if errors.Is(err, errDrift) {
			q.update(e, i, "stale")
			stop(i, "stale")
			return
		}
		if err != nil {
			q.update(e, i, "unconfirmed")
			stop(i, "unconfirmed")
			return
		}
		e.accepted[i] = step.accepted()
		if !kubeDigest.MatchString(e.accepted[i]) {
			q.update(e, i, "unconfirmed")
			stop(i, "unconfirmed")
			return
		}
		if q.update(e, i, "verifying") != nil {
			q.finish(e, "unconfirmed", "")
			return
		}
		if result := q.verify(ctx, step); result != ready {
			if q.update(e, i, string(result)) == nil && result == rolloutFailed && e.plan.AutoRollback && ctx.Err() == nil {
				q.finish(e, q.rollback(ctx, e, e.plan.Created, nil), "")
			} else {
				q.finish(e, "unconfirmed", "")
			}
			return
		}
		if q.update(e, i, "applied") != nil {
			stop(i, "unconfirmed")
			return
		}
	}
	q.finish(e, "applied", "")
}
