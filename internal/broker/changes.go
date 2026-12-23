package broker

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"golang.org/x/term"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker/internal/kubectl"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
)

const ChangeUsage = `Host commands
  permit changes run [--kubectl GRANT] [--ecs CLUSTER] codex|claude|sh [options] [task]
  permit changes list [--recoverable]
  permit changes show ID
  permit changes review ID
  permit changes status ID
  permit changes rollback ID

Select one or both platforms. ECS needs a role-pinned checkout scope.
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
	case args[0] == "run":
		return launchChanges(home, cwd, args[1:])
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

func launchChanges(home, cwd string, args []string) (result error) {
	var grant, cluster string
	f := flag.NewFlagSet("changes run", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.Func("kubectl", "", func(v string) error {
		if grant != "" || !policy.GrantName.MatchString(v) {
			return changes.ErrProposal
		}
		grant = v
		return nil
	})
	f.Func("ecs", "", func(v string) error {
		if cluster != "" || !aws.SimpleID.MatchString(v) {
			return changes.ErrProposal
		}
		cluster = v
		return nil
	})
	if f.Parse(args) != nil || f.NArg() == 0 || grant == "" && cluster == "" {
		return policy.UsageError(ChangeUsage)
	}
	agent := f.Arg(0)
	forward, err := session.AgentArgs(agent, f.Args()[1:])
	if err != nil {
		return err
	}
	if err = session.CheckWorkspace(home, cwd); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var k *kubectl.Session
	var ecsClient *AWS
	if grant != "" {
		g, err := settings.LoadKube(home, grant)
		if err != nil {
			return err
		}
		k, err = kubectl.Open(ctx, home, cwd, g)
		if err != nil {
			return err
		}
	}
	if cluster != "" {
		s, err := settings.LaunchScope(home, cwd)
		if err != nil {
			return err
		}
		s, err = s.PinECS(cluster)
		if err != nil {
			return err
		}
		b, err := openAWS(ctx, home, s)
		if err != nil {
			return err
		}
		if _, err = b.verifyIdentity(); err != nil {
			return err
		}
		ecsClient = &b
	}
	info := audit.SessionInfo{Provider: "changes", Agent: agent, Effective: audit.Evidence(changeGrants(k, ecsClient).Rules("session"))}
	mode := session.Options{Changes: true, Kube: kubeAccess(k), Cluster: cluster, Banner: "Permit · change proposals only · review separately with permit changes list\n"}
	if ecsClient != nil {
		mode.Preset, mode.Deny = ecsClient.PresetName(), ecsClient.Deny
		info.Account, info.Region = ecsClient.Account[8:], ecsClient.Region
		mode.Banner += fmt.Sprintf("ECS · %s · %s · %s · %s\n", ecsClient.Account, ecsClient.Region, cluster, ecsClient.PinLabel())
	}
	if k != nil {
		mode.Banner += fmt.Sprintf("Kubernetes · %s · namespace %s · logs %t\n", k.Grant.Context, k.Grant.Namespace, k.Grant.Logs)
	}
	j, err := audit.OpenSession(home, cwd, info)
	if err != nil {
		return err
	}
	pruneReviews(home)
	q := newChangeQueue(ctx, j, home, cwd, agent, k, ecsClient)
	done := make(chan struct{})
	go func() { defer close(done); q.watch(ctx) }()
	defer func() {
		cancel()
		<-done
		for _, entry := range q.pending() {
			q.finish(entry, "cancelled", "")
		}
		if closeErr := j.Close(result != nil); closeErr != nil {
			result = closeErr
		}
	}()
	return runMediated(ctx, cancel, home, cwd, agent, forward, mode, q.handle, io.Discard, j)
}

func newChangeQueue(ctx context.Context, j *audit.Journal, home, cwd, agent string, k *kubectl.Session, ecsClient *AWS) *changeQueue {
	q := &changeQueue{home: home, j: j, base: changes.Plan{Workspace: cwd, Agent: agent}}
	if k != nil {
		g := k.Grant
		q.base.Kube = &changes.KubeScope{Logs: g.Logs, Grant: g.Name, Context: g.Context, Namespace: g.Namespace, Fingerprint: g.Fingerprint, Created: g.Created}
	}
	if ecsClient != nil {
		pinned := ecsClient.Scope
		q.base.ECS = &pinned
	}
	prepare := func(s changes.Spec, created time.Time, r *changes.Restoration) (changes.Prepared, error) {
		switch {
		case s.Platform == "kube" && k != nil:
			return deploymentTarget(k).Prepare(ctx, s, created, r)
		case s.Platform == "ecs" && ecsClient != nil:
			current := func() bool {
				return q.currentECS(ecsClient)
			}
			return ecsClient.ecs().Prepare(ctx, s, current, r)
		}
		return changes.Prepared{}, policy.ScopeError("Target platform outside this session")
	}
	q.inspect = func(s changes.Spec, created time.Time) (changes.Prepared, error) {
		return prepare(s, created, nil)
	}
	q.restore = func(r changes.Restoration, created time.Time) (changes.Prepared, error) {
		s, ok := r.Original.Inverse()
		if !ok {
			return changes.Prepared{}, changes.ErrDrift
		}
		return prepare(s, created, &r)
	}
	q.handle = q.handler(ctx, k, ecsClient)
	return q
}

func (q *changeQueue) currentECS(ecsClient *AWS) bool {
	saved, err := settings.LaunchScope(q.home, q.base.Workspace)
	if err != nil || q.base.ECS == nil {
		return false
	}
	pinned, err := saved.PinECS(q.base.ECS.Cluster)
	return err == nil && pinned == *q.base.ECS && ecsClient.Scope == pinned
}

func (q *changeQueue) handler(ctx context.Context, k *kubectl.Session, ecsClient *AWS) requestHandler {
	return (binding{ctx: ctx, queue: q, kube: k, aws: ecsClient, grants: changeGrants(k, ecsClient)}).handle
}

func changeGrants(k *kubectl.Session, ecs *AWS) access.Grants {
	g := access.Grants{Changes: true}
	if k != nil {
		g.Kubernetes = &k.Grant
	}
	if ecs != nil {
		g.AWS = &ecs.Scope
	}
	return g
}

func (b binding) runChange(r access.Request, t *audit.Trace, out *audit.Outcome) ([]byte, error) {
	var receipt *changes.Receipt
	var err error
	switch r.Decision.Action {
	case "changes propose":
		receipt, err = b.queue.propose(b.ctx, r.Proposal, t)
	case "changes status":
		receipt, err = b.queue.receipt(r.ChangeID)
	case "changes scope":
		scope := map[string]any{"maxTargets": changes.MaxSteps, "approvalRequired": true}
		if b.kube != nil {
			scope["namespace"] = b.kube.Grant.Namespace
		}
		if b.aws != nil {
			scope["ecsCluster"] = b.aws.Cluster
		}
		return json.Marshal(scope)
	default:
		return nil, policy.ErrDenied
	}
	if err != nil {
		return nil, err
	}
	out.ChangeID, out.ChangeRequest = receipt.ID, receipt.Request
	if r.Decision.Action == "changes propose" {
		out.Status = "submitted"
		if receipt.Request != t.ID {
			out.Status = "existing"
		}
	}
	return json.Marshal(receipt)
}
