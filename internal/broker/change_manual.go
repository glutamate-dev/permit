package broker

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

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/broker/internal/kubectl"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
)

// A fresh terminal operation opens today's credentials and validates them
// against the saved targets. Missing access never widens the usable scope.
func recoveryQueue(ctx context.Context, home string, j *audit.Journal, p changes.Plan) *changeQueue {
	var k *kubectl.Session
	var b *AWS
	if want := p.Kube; want != nil {
		g, err := settings.LoadKube(home, want.Grant)
		if err == nil && g.Logs == want.Logs && g.Context == want.Context && g.Namespace == want.Namespace && g.Fingerprint == want.Fingerprint && g.Created.Equal(want.Created) {
			k, _ = kubectl.Open(ctx, home, p.Workspace, g)
		}
	}
	if want := p.ECS; want != nil {
		if saved, err := settings.LaunchScope(home, p.Workspace); err == nil {
			reviewed, _ := want.ForChanges(want.Cluster)
			if got, err := saved.ForChanges(want.Cluster); err == nil && got == reviewed {
				if aws, err := openAWS(ctx, home, got); err == nil {
					b = &aws
				}
			}
		}
	}
	q := newQueue(j, home, p.Workspace, p.Agent)
	if q.aim(ctx, k, b) != nil {
		_ = q.aim(ctx, k, nil)
	}
	return q
}

type recoveryFactory func(context.Context, string, *audit.Journal, changes.Plan) *changeQueue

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
	if !changes.RecoverableState(e.Receipt.State) {
		return errors.New("No stopped or completed execution to recover. Check permit changes status ID")
	}
	workspace, err := filepath.EvalSymlinks(p.Workspace)
	if err != nil || workspace != p.Workspace || session.CheckWorkspace(home, workspace) != nil {
		return errors.New("Cannot verify the original workspace. Check the original checkout and live targets manually")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return audit.ErrHistory
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return audit.ErrHistory
	}
	// If the original broker has exited, mark recovery as active for status
	// readers. A running broker already holds this lock. The private plan
	// lock above excludes other reviewers for this set in either case.
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil && !errors.Is(err, syscall.EWOULDBLOCK) {
		return audit.ErrHistory
	}
	j := &audit.Journal{File: f}
	created := time.Now().UTC()
	record, err := lock.Stat()
	if err != nil {
		return errRecovery
	}
	deadline := record.ModTime().Add(audit.Lifetime)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	q := open(ctx, home, j, p)
	e.target = q.changeTarget
	var text strings.Builder
	fmt.Fprintf(&text, "Permit · manual rollback %s · %s\nOriginal session %s in %s\n", id, e.Receipt.State, p.Session, strconv.QuoteToASCII(p.Workspace))
	p.RenderScopes(&text)
	fmt.Fprintln(&text, "\nLive checks in recovery order. Only matching targets are eligible.")
	review := changes.RollbackReview{}
	for i := len(p.Steps) - 1; i >= 0; i-- {
		x := p.Steps[i]
		result := e.Receipt.Results[i]
		fmt.Fprintf(&text, "\n#%d %s · %s", i+1, x.Spec.Target(), result.State)
		if result.Rollback != "" {
			fmt.Fprintf(&text, " · %s", result.Rollback)
		}
		fmt.Fprintln(&text)
		if !e.Candidate(i, true) {
			fmt.Fprintln(&text, "   Skip · no outstanding write.")
			continue
		}
		if _, ok := x.Inverse(); !ok {
			fmt.Fprintln(&text, "   Skip · "+x.RecoveryText())
			continue
		}
		if e.Accepted[i] == "" || result.Rollback == "rollback_unconfirmed" {
			fmt.Fprintln(&text, "   WARNING · uncertain outcome. A matching live target does not prove which actor changed it.")
		} else if strings.HasPrefix(result.State, "verify_") || strings.HasPrefix(result.Rollback, "restore_") {
			fmt.Fprintln(&text, "   WARNING · Previous verification did not pass. Check current workload health before restoring.")
		}
		step, err := q.restore(e.guard(i), created)
		if err != nil || !step.Executable() {
			fmt.Fprintln(&text, "   Skip · target changed, already restored, or access could not be verified. Check manually.")
			continue
		}
		review[i] = changes.Digest(step.Preview)
		fmt.Fprintln(&text, "   Restore · "+x.RecoveryText())
		for _, detail := range step.Preview.Details {
			fmt.Fprintf(&text, "   %s\n", strconv.Quote(detail))
		}
	}
	if len(review) == 0 {
		if _, err = io.WriteString(out, text.String()); err != nil {
			return err
		}
		return errors.New("No eligible targets. No recovery writes sent")
	}
	e.Manual = changes.Digest([]any{e.Digest, created, review})
	fmt.Fprintln(&text, "\nRestoring a version can start another rollout. Tags can move. Restarts and external effects cannot be undone.")
	p.RenderChecks(&text)
	fmt.Fprintf(&text, "Recovery record retained until %s at the latest\nRecovery SHA-256  %s\n", deadline.Format(time.RFC3339), e.Manual)
	challenge := "rollback " + id[len(id)-6:]
	fmt.Fprintf(&text, "Type %q to restore %s, or Enter to cancel.\n> ", challenge, audit.Quantity(len(review), "eligible target"))
	if _, err = io.WriteString(out, text.String()); err != nil {
		return err
	}
	reader := changes.DecisionReader(in)
	line, err := reader.ReadString('\n')
	if err == nil && line == "\n" {
		return nil
	}
	if err != nil || line != challenge+"\n" || ctx.Err() != nil {
		return errors.New("No recovery approved")
	}
	if e.confirmedZero, err = p.ConfirmZero(reader, out, review); err != nil {
		return err
	}
	result := q.rollback(ctx, e, created, review)
	if q.update(e, -1, result) != nil {
		return audit.ErrHistory
	}
	if err = changeStatus(out, home, id); err != nil {
		return err
	}
	if result != "rolled_back" {
		return errors.New("Recovery is incomplete. Check individual outcomes and verify live state")
	}
	return nil
}
