package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"golang.org/x/term"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker/internal/kubectl"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
)

const ChangeUsage = `Host commands
  permit access on changes.kube|changes.ecs [--cluster NAME]
  permit changes list [--recoverable]
  permit changes show ID
  permit changes review ID
  permit changes status ID
  permit changes rollback ID

Switch on one or both platforms. ECS needs a role-pinned checkout scope.
Review in a separate trusted host terminal. Approval starts execution.
Approval is bound to the live session and the reviewed state. Scaling to
zero requires separate confirmation. Permit verifies readiness after each
write. Rejections, stale targets and confirmed rollout failures can trigger
the approved rollback. Uncertain outcomes stop execution for manual review.
Recovery records last up to 30 days.`

func ChangesHost(home, cwd string, args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return policy.UsageError(ChangeUsage)
	}
	switch {
	case len(args) == 1 && args[0] == "list":
		return listChanges(out, home)
	case slices.Equal(args, []string{"list", "--recoverable"}):
		return listRecoveries(out, home)
	case len(args) == 2 && args[0] == "status":
		return changeStatus(out, home, args[1])
	case len(args) == 2 && args[0] == "show":
		p, err := pendingReview(home, args[1])
		if err != nil {
			return err
		}
		_, err = fmt.Fprint(out, p.Render())
		return err
	case len(args) == 2 && (args[0] == "review" || args[0] == "rollback"):
		if in != os.Stdin || out != os.Stdout || !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
			if args[0] == "rollback" {
				return errors.New("Rollback requires an interactive host terminal. Use permit changes status ID to inspect recorded outcomes")
			}
			return errors.New("Review requires an interactive host terminal. Use permit changes show ID to inspect a pending proposal")
		}
		if args[0] == "rollback" {
			return manualRollback(home, args[1], in, out, recoveryQueue)
		}
		return reviewChange(home, args[1], in, out)
	}
	return policy.UsageError(ChangeUsage)
}

func newQueue(j *audit.Journal, home, cwd, agent string) *changeQueue {
	return &changeQueue{home: home, j: j, workspace: cwd, agent: agent, changeTarget: &changeTarget{}}
}

// changeTarget is the authority one plan was inspected and reviewed with.
// A queued plan keeps its target when the operator changes other access.
type changeTarget struct {
	kube    *changes.KubeScope
	ecs     *aws.Scope
	inspect func(changes.Spec, time.Time) (changes.Prepared, error)
	restore func(changes.Restoration, time.Time) (changes.Prepared, error)
}

// aim points new proposals at the given clients. Plans already in the
// queue are unaffected. An unchanged scope keeps the current target.
func (q *changeQueue) aim(ctx context.Context, k *kubectl.Session, b *AWS) error {
	next := &changeTarget{}
	if k != nil {
		g := k.Grant
		next.kube = &changes.KubeScope{Logs: g.Logs, Grant: g.Name, Context: g.Context, Namespace: g.Namespace, Fingerprint: g.Fingerprint, Created: g.Created}
	}
	if b != nil {
		pinned, err := b.ForChanges(b.Cluster)
		if err != nil {
			return err
		}
		client := *b
		client.Scope, b, next.ecs = pinned, &client, &pinned
	}
	if q.inspect != nil && changes.Digest([]any{next.kube, next.ecs}) == q.scopeDigest() {
		return nil
	}
	prepare := func(s changes.Spec, created time.Time, r *changes.Restoration) (changes.Prepared, error) {
		switch {
		case s.Platform == "kube" && k != nil:
			return deploymentTarget(k).Prepare(ctx, s, created, r)
		case s.Platform == "ecs" && b != nil:
			return b.ecs().Prepare(ctx, s, func() bool { return q.currentECS(b.Scope) }, r)
		}
		return changes.Prepared{}, policy.ScopeError("Target platform outside this session")
	}
	next.inspect = func(s changes.Spec, created time.Time) (changes.Prepared, error) {
		return prepare(s, created, nil)
	}
	next.restore = func(r changes.Restoration, created time.Time) (changes.Prepared, error) {
		s, ok := r.Original.Inverse()
		if !ok {
			return changes.Prepared{}, changes.ErrDrift
		}
		return prepare(s, created, &r)
	}
	q.changeTarget = next
	return nil
}

func (t *changeTarget) scopeDigest() string { return changes.Digest([]any{t.kube, t.ecs}) }

// The saved scope must still cover the plan. Switching off unrelated reads
// or new proposals does not interrupt an approved plan.
func (q *changeQueue) currentECS(want aws.Scope) bool {
	saved, err := settings.LaunchScope(q.home, q.workspace)
	if err != nil {
		return false
	}
	pinned, err := saved.ForChanges(want.Cluster)
	return err == nil && pinned == want
}

// Open the platforms that are switched on before inspecting a proposal.
func (c call) aimQueue() error {
	var k *kubectl.Session
	var b *AWS
	if c.grants.ChangeKube {
		var err error
		if k, err = c.clients.kubeFor(*c.grants.Kubernetes); err != nil {
			return err
		}
	}
	if c.grants.ChangeECS != "" {
		s := *c.grants.AWS
		s.Cluster = c.grants.ChangeECS
		client, err := c.clients.awsFor(s)
		if err != nil {
			return err
		}
		b = &client
	}
	return c.queue.aim(c.ctx, k, b)
}

func (c call) runChange(t *audit.Trace, out *audit.Outcome) ([]byte, error) {
	var receipt *changes.Receipt
	var err error
	switch c.Decision.Action {
	case "changes propose":
		if err = c.aimQueue(); err == nil {
			receipt, err = c.queue.propose(c.ctx, c.Proposal, t)
		}
	case "changes status":
		receipt, err = c.queue.receipt(c.ChangeID)
	case "changes scope":
		scope := map[string]any{"maxTargets": changes.MaxSteps, "approvalRequired": true}
		if c.grants.ChangeKube {
			scope["namespace"] = c.grants.Kubernetes.Namespace
		}
		if c.grants.ChangeECS != "" {
			scope["ecsCluster"] = c.grants.ChangeECS
		}
		return json.Marshal(scope)
	default:
		return nil, policy.ErrDenied
	}
	if err != nil {
		return nil, err
	}
	out.ChangeID, out.ChangeRequest = receipt.ID, receipt.Request
	if c.Decision.Action == "changes propose" {
		out.Status = "submitted"
		if receipt.Request != t.ID {
			out.Status = "existing"
		}
	}
	return json.Marshal(receipt)
}
