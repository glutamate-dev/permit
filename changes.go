package main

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
)

const changeUsage = `Host commands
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

func changesCommand(args []string, in io.Reader, out io.Writer) error {
	dir := clientDir()
	if len(args) == 0 || slices.Contains([]string{"help", "--help", "-h"}, args[0]) {
		if dir == "" {
			fmt.Fprintf(out, "%s\n\n", changeUsage)
		}
		_, err := fmt.Fprintln(out, proposalHelp)
		return err
	}
	if dir != "" {
		cmd := []string{"changes", args[0]}
		switch {
		case args[0] == "scope" && len(args) == 1:
		case args[0] == "status" && len(args) == 2 && changeID.MatchString(args[1]):
			cmd = append(cmd, args[1])
		case args[0] == "propose" && len(args) == 1:
			raw, err := io.ReadAll(io.LimitReader(in, maxProposalBytes+1))
			if err != nil || len(raw) > maxProposalBytes {
				return errProposal
			}
			cmd = append(cmd, string(raw))
		case args[0] == "review" || args[0] == "approve" || args[0] == "reject" || args[0] == "run" || args[0] == "rollback":
			return policyError("Only the operator can review changes in a separate host terminal")
		default:
			return usageError(proposalHelp)
		}
		return sendRequest(dir, cmd, presentation{}, out)
	}
	home, cwd, err := localPaths()
	if err != nil {
		return err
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
		_, err = fmt.Fprint(out, p.render())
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
	return usageError(changeUsage)
}

func pinECS(s scope, cluster string) (scope, error) {
	if s.validateLocal() != nil || s.RoleID == "" || !simpleID.MatchString(cluster) || s.Cluster != "*" && s.Cluster != cluster {
		return scope{}, scopeError("Select one permitted ECS cluster in a role-pinned checkout. Run permit setup to review the role")
	}
	s.Cluster = cluster
	return s, nil
}

func launchChanges(home, cwd string, args []string) (result error) {
	var grant, cluster string
	f := flag.NewFlagSet("changes run", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.Func("kubectl", "", func(v string) error {
		if grant != "" || !grantName.MatchString(v) {
			return errProposal
		}
		grant = v
		return nil
	})
	f.Func("ecs", "", func(v string) error {
		if cluster != "" || !simpleID.MatchString(v) {
			return errProposal
		}
		cluster = v
		return nil
	})
	if f.Parse(args) != nil || f.NArg() == 0 || grant == "" && cluster == "" {
		return usageError(changeUsage)
	}
	agent := f.Arg(0)
	forward, err := agentArgs(agent, f.Args()[1:])
	if err != nil {
		return err
	}
	if err = checkWorkspace(home, cwd); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var k *kubeSession
	var aws *broker
	if grant != "" {
		g, err := loadKube(home, grant)
		if err != nil {
			return err
		}
		k, err = openKube(ctx, home, cwd, g)
		if err != nil {
			return err
		}
	}
	if cluster != "" {
		s, err := launchScope(home, cwd)
		if err != nil {
			return err
		}
		s, err = pinECS(s, cluster)
		if err != nil {
			return err
		}
		b, err := openBroker(ctx, home, s)
		if err != nil {
			return err
		}
		if _, err = b.verifyIdentity(); err != nil {
			return err
		}
		aws = &b
	}
	info := sessionInfo{Provider: "changes", Agent: agent}
	mode := sessionOptions{changes: true, kube: k, cluster: cluster, banner: "Permit · change proposals only · review separately with permit changes list\n"}
	if aws != nil {
		info.Account, info.Region = aws.Account[8:], aws.Region
		mode.banner += fmt.Sprintf("ECS · %s · %s · %s · %s\n", aws.Account, aws.Region, cluster, aws.pinLabel())
	}
	if k != nil {
		mode.banner += fmt.Sprintf("Kubernetes · %s · namespace %s · logs %t\n", k.grant.Context, k.grant.Namespace, k.grant.Logs)
	}
	j, err := openSessionJournal(home, cwd, info)
	if err != nil {
		return err
	}
	pruneReviews(home)
	q := newChangeQueue(ctx, j, home, cwd, agent, k, aws)
	done := make(chan struct{})
	go func() { defer close(done); q.watch(ctx) }()
	defer func() {
		cancel()
		<-done
		for _, entry := range q.pending() {
			q.finish(entry, "cancelled", "")
		}
		if closeErr := j.close(result != nil); closeErr != nil {
			result = closeErr
		}
	}()
	return runMediated(ctx, cancel, home, cwd, agent, forward, mode, q.handle, io.Discard, j)
}

func newChangeQueue(ctx context.Context, j *journal, home, cwd, agent string, k *kubeSession, aws *broker) *changeQueue {
	q := &changeQueue{home: home, j: j, base: changePlan{Workspace: cwd, Agent: agent, AutoRollback: true, VerifyReady: true}}
	if k != nil {
		g := k.grant
		q.base.Kube = &changeKubeScope{g.Name, g.Context, g.Namespace, g.Fingerprint, g.Created}
	}
	if aws != nil {
		pinned := aws.scope
		q.base.ECS = &pinned
	}
	prepare := func(s changeSpec, created time.Time, r *restoration) (inspectedChange, error) {
		switch {
		case s.Platform == "kube" && k != nil:
			return k.prepareDeployment(ctx, s, created, r)
		case s.Platform == "ecs" && aws != nil:
			current := func() bool {
				return q.currentECS(aws)
			}
			return aws.prepareService(ctx, s, current, r)
		}
		return inspectedChange{}, scopeError("Target platform outside this session")
	}
	q.inspect = func(s changeSpec, created time.Time) (inspectedChange, error) {
		return prepare(s, created, nil)
	}
	q.restore = func(r restoration, created time.Time) (inspectedChange, error) {
		s, ok := r.original.inverse()
		if !ok {
			return inspectedChange{}, errDrift
		}
		return prepare(s, created, &r)
	}
	q.handle = q.handler(ctx, k, aws)
	return q
}

func (q *changeQueue) currentECS(aws *broker) bool {
	saved, err := launchScope(q.home, q.base.Workspace)
	if err != nil || q.base.ECS == nil {
		return false
	}
	pinned, err := pinECS(saved, q.base.ECS.Cluster)
	return err == nil && pinned == *q.base.ECS && aws.scope == pinned
}

func changeAWSRead(key string) bool {
	return key == "ecs list-services" || key == "ecs describe-services" || key == summaryKey
}

func (q *changeQueue) handler(ctx context.Context, k *kubeSession, aws *broker) requestHandler {
	return func(args []string, j *journal) ([]byte, error) {
		if j == nil || j != q.j {
			return nil, errHistory
		}
		if len(args) > 0 && args[0] == "kubectl" && k != nil {
			return k.handler(ctx)(args, j)
		}
		var err error
		var specs []changeSpec
		switch {
		case aws != nil && changeAWSRead(actionName(args)):
			if q.currentECS(aws) {
				return aws.tracked(args, j)
			}
			err = scopeError("Saved ECS scope changed. End this session")
		case slices.Equal(args, []string{"changes", "scope"}):
		case len(args) == 3 && args[0] == "changes" && args[1] == "status" && changeID.MatchString(args[2]):
		case len(args) == 3 && args[0] == "changes" && args[1] == "propose":
			specs, err = parseProposal(args[2])
			// Check the complete set before recording an allow or reading
			// even the first target.
			for _, s := range specs {
				if s.Platform == "kube" && k == nil || s.Platform == "ecs" && aws == nil {
					err = scopeError("Target platform outside this session")
					break
				}
			}
		default:
			err = policyError("Use permit changes help. Direct writes and agent approvals are blocked")
		}
		if recordErr := j.decision(args, err); recordErr != nil {
			return nil, recordErr
		}
		if err != nil {
			return nil, err
		}
		switch args[1] {
		case "propose":
			return j.outcome(q.propose(ctx, specs))
		case "status":
			return j.outcome(q.receipt(args[2]))
		default:
			scope := map[string]any{"maxTargets": maxChangeSteps, "approvalRequired": true}
			if k != nil {
				scope["namespace"] = k.grant.Namespace
			}
			if aws != nil {
				scope["ecsCluster"] = aws.Cluster
			}
			return j.outcome(json.Marshal(scope))
		}
	}
}
