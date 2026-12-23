package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// A fresh terminal operation opens today's credentials and validates them
// against the saved targets. Missing access never widens the usable scope.
func recoveryQueue(ctx context.Context, home string, j *journal, p changePlan) *changeQueue {
	var k *kubeSession
	var b *broker
	if want := p.Kube; want != nil {
		g, err := loadKube(home, want.Grant)
		if err == nil && g.Context == want.Context && g.Namespace == want.Namespace && g.Fingerprint == want.Fingerprint && g.Created.Equal(want.Created) {
			k, _ = openKube(ctx, home, p.Workspace, g)
		}
	}
	if want := p.ECS; want != nil {
		if saved, err := launchScope(home, p.Workspace); err == nil {
			if got, err := pinECS(saved, want.Cluster); err == nil && got == *want {
				if aws, err := openBroker(ctx, home, got); err == nil {
					b = &aws
				}
			}
		}
	}
	return newChangeQueue(ctx, j, home, p.Workspace, p.Agent, k, b)
}

type recoveryFactory func(context.Context, string, *journal, changePlan) *changeQueue

func manualRollback(home, id string, in io.Reader, out io.Writer, open recoveryFactory) error {
	p, lock, err := lockRecovery(home, id)
	if err != nil {
		return err
	}
	defer lock.Close()
	path := filepath.Join(filepath.Dir(lock.Name()), p.Session)
	e, err := recordedChange(path, p)
	if err != nil {
		return err
	}
	if !recoverableState(e.receipt.State) {
		return errors.New("No stopped or completed execution to recover. Check permit changes status ID")
	}
	workspace, err := filepath.EvalSymlinks(p.Workspace)
	if err != nil || workspace != p.Workspace || checkWorkspace(home, workspace) != nil {
		return errors.New("Cannot verify the original workspace. Check the original checkout and live targets manually")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return errHistory
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return errHistory
	}
	// If the original broker has exited, mark recovery as active for status
	// readers. A running broker already holds this lock. The private plan
	// lock above excludes other reviewers for this set in either case.
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil && !errors.Is(err, syscall.EWOULDBLOCK) {
		return errHistory
	}
	j := &journal{file: f}
	created := time.Now().UTC()
	record, err := lock.Stat()
	if err != nil {
		return errRecovery
	}
	deadline := record.ModTime().Add(historyLifetime)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	q := open(ctx, home, j, p)
	var text strings.Builder
	fmt.Fprintf(&text, "Permit · manual rollback %s · %s\nOriginal session %s in %s\n", id, e.receipt.State, p.Session, strconv.QuoteToASCII(p.Workspace))
	p.renderScopes(&text)
	fmt.Fprintln(&text, "\nLive checks in recovery order. Only matching targets are eligible.")
	review := rollbackReview{}
	for i := len(p.Steps) - 1; i >= 0; i-- {
		x := p.Steps[i]
		result := e.receipt.Results[i]
		fmt.Fprintf(&text, "\n#%d %s · %s", i+1, x.Spec.target(), result.State)
		if result.Rollback != "" {
			fmt.Fprintf(&text, " · %s", result.Rollback)
		}
		fmt.Fprintln(&text)
		if !e.candidate(i, true) {
			fmt.Fprintln(&text, "   Skip · no outstanding write.")
			continue
		}
		if _, ok := x.inverse(); !ok {
			fmt.Fprintln(&text, "   Skip · "+x.recoveryText())
			continue
		}
		if e.accepted[i] == "" || result.Rollback == "rollback_unconfirmed" {
			fmt.Fprintln(&text, "   WARNING · uncertain outcome. A matching live target does not prove which actor changed it.")
		} else if strings.HasPrefix(result.State, "verify_") || strings.HasPrefix(result.Rollback, "restore_") {
			fmt.Fprintln(&text, "   WARNING · Previous verification did not pass. Check current workload health before restoring.")
		}
		step, err := q.restore(e.guard(i), created)
		if err != nil || !step.executable() {
			fmt.Fprintln(&text, "   Skip · target changed, already restored, or access could not be verified. Check manually.")
			continue
		}
		review[i] = changeDigest(step.preview)
		fmt.Fprintln(&text, "   Restore · "+x.recoveryText())
		for _, detail := range step.preview.Details {
			fmt.Fprintf(&text, "   %s\n", strconv.Quote(detail))
		}
	}
	if len(review) == 0 {
		if _, err = io.WriteString(out, text.String()); err != nil {
			return err
		}
		return errors.New("No eligible targets. No recovery writes sent")
	}
	e.manual = changeDigest([]any{e.digest, created, review})
	fmt.Fprintln(&text, "\nRestoring a version can start another rollout. Tags can move. Restarts and external effects cannot be undone.")
	p.renderChecks(&text)
	fmt.Fprintf(&text, "Recovery record retained until %s at the latest\nRecovery SHA-256  %s\n", deadline.Format(time.RFC3339), e.manual)
	challenge := "rollback " + id[len(id)-6:]
	fmt.Fprintf(&text, "Type %q to restore %s, or Enter to cancel.\n> ", challenge, quantity(len(review), "eligible target"))
	if _, err = io.WriteString(out, text.String()); err != nil {
		return err
	}
	reader := decisionReader(in)
	line, err := reader.ReadString('\n')
	if err == nil && line == "\n" {
		return nil
	}
	if err != nil || line != challenge+"\n" || ctx.Err() != nil {
		return errors.New("No recovery approved")
	}
	if _, err = p.confirmZero(reader, out, review); err != nil {
		return err
	}
	result := q.rollback(ctx, e, created, review)
	if q.update(e, -1, result) != nil {
		return errHistory
	}
	if err = changeStatus(out, home, id); err != nil {
		return err
	}
	if result != "rolled_back" {
		return errors.New("Recovery is incomplete. Check individual outcomes and verify live state")
	}
	return nil
}
