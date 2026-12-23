package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var errReview = errors.New("No active pending change set for that ID. Use permit changes list or permit status --events")

// A review is live only while its broker holds the journal lock. Elapsed
// time alone never authorizes or retires a proposal.
func reviewActive(home string, p changePlan) (bool, error) {
	dir, err := historyDir(home, false)
	if err != nil || dir == "" {
		return false, err
	}
	f, err := openJournal(filepath.Join(dir, p.Session))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return true, nil
	}
	return false, err
}

func pruneReviews(home string) {
	for _, kind := range []string{"change", "decision"} {
		ids, err := grantNames(home, kind)
		if err != nil {
			continue
		}
		for _, id := range ids {
			if !changeID.MatchString(id) {
				continue
			}
			path, err := grantFile(home, kind, id)
			if err != nil {
				continue
			}
			if kind == "change" {
				var p changePlan
				if readGrant(home, kind, id, &p) != nil || p.ID != id || !p.valid() {
					continue
				}
				if active, err := reviewActive(home, p); err != nil || active {
					continue
				}
			} else {
				plan, err := grantFile(home, "change", id)
				if err != nil {
					continue
				}
				if _, err := os.Lstat(plan); !os.IsNotExist(err) {
					continue
				}
				var d changeDecision
				if readGrant(home, kind, id, &d) != nil || d.ID != id || !d.valid() {
					continue
				}
			}
			_ = os.Remove(path)
		}
	}
}

func (p changePlan) valid() bool {
	if !p.AutoRollback || !changeID.MatchString(p.ID) || !journalName.MatchString(p.Session) || !filepath.IsAbs(p.Workspace) ||
		!slices.Contains(launchers, p.Agent) || p.Created.IsZero() || p.VerifyReady != p.LegacyExpiry.IsZero() ||
		len(p.Steps) < 1 || len(p.Steps) > maxChangeSteps {
		return false
	}
	if k := p.Kube; k != nil && (!grantName.MatchString(k.Grant) || !kubeContextName.MatchString(k.Context) ||
		!kubeLabel.MatchString(k.Namespace) || !kubeDigest.MatchString(k.Fingerprint) || k.Created.IsZero()) {
		return false
	}
	if a := p.ECS; a != nil && (a.validateLocal() != nil || a.RoleID == "" || !simpleID.MatchString(a.Cluster)) {
		return false
	}
	seen := map[string]bool{}
	for _, step := range p.Steps {
		s := step.Spec
		if !s.valid() || seen[s.target()] || step.Before < 0 || !kubeDigest.MatchString(step.State) ||
			!kubeDigest.MatchString(step.Target) || s.Platform == "ecs" && !kubeDigest.MatchString(step.Primary) ||
			s.Platform == "kube" && p.Kube == nil || s.Platform == "ecs" && p.ECS == nil {
			return false
		}
		seen[s.target()] = true
	}
	return true
}

func (d changeDecision) valid() bool {
	if d.ConfirmedZero && d.Choice != "approve" || !changeID.MatchString(d.ID) || !kubeDigest.MatchString(d.Digest) || len(d.Feedback) > 240 {
		return false
	}
	for _, c := range d.Feedback {
		if c < ' ' || c > '~' {
			return false
		}
	}
	switch d.Choice {
	case "approve":
		return d.Feedback == ""
	case "reject":
		return true
	case "revise":
		return strings.TrimSpace(d.Feedback) != ""
	}
	return false
}

// A private journal lock distinguishes a running broker from files left
// behind by an interrupted session. Only that broker holds an executable plan.
func pendingReview(home, id string) (changePlan, error) {
	var p changePlan
	if !changeID.MatchString(id) || readGrant(home, "change", id, &p) != nil || p.ID != id || !p.valid() || !p.VerifyReady {
		return changePlan{}, errReview
	}
	if active, err := reviewActive(home, p); err != nil || !active {
		return changePlan{}, errReview
	}
	path, err := grantFile(home, "decision", id)
	if err != nil {
		return changePlan{}, errReview
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return changePlan{}, errReview
	}
	return p, nil
}

func listChanges(w io.Writer, home string) error {
	ids, err := grantNames(home, "change")
	if err != nil {
		return err
	}
	found := false
	for _, id := range ids {
		p, err := pendingReview(home, id)
		if err != nil {
			continue
		}
		found = true
		if _, err = fmt.Fprintf(w, "%s  %s  %s  %d targets  proposed %s\n", p.ID, p.Agent, strconv.QuoteToASCII(filepath.Base(p.Workspace)), len(p.Steps), p.Created.Format(time.RFC3339)); err != nil {
			return err
		}
	}
	if !found {
		_, err = fmt.Fprintln(w, "No pending change sets.")
	}
	return err
}

func (p changePlan) renderScopes(out *strings.Builder) {
	if k := p.Kube; k != nil {
		fmt.Fprintf(out, "Kubernetes · grant %s · context %s · namespace %s\n", k.Grant, k.Context, k.Namespace)
	}
	if a := p.ECS; a != nil {
		fmt.Fprintf(out, "ECS · account %s · region %s · cluster %s\nAWS profile %s · role %s\n", a.Account, a.Region, a.Cluster, a.Profile, a.RoleID)
	}
}

func (p changePlan) renderChecks(out *strings.Builder) {
	fmt.Fprintln(out, "\nBefore each write · Verify access, resource identity, version and scale. Degraded workloads are eligible.")
	fmt.Fprintf(out, "After each write · Read back the exact change and wait up to %d minutes for readiness before proceeding.\n", int(readinessTimeout/time.Minute))
	if p.Kube != nil {
		fmt.Fprintln(out, "   Kubernetes · The controller must observe the expected generation with all requested replicas updated, ready and available.")
	}
	if p.ECS != nil {
		fmt.Fprintln(out, "   ECS · The expected primary must be the only deployment with the requested tasks running and none pending.")
		fmt.Fprintln(out, "   ECS has no conditional update. State can change between the last check and the write.")
	}
}

func (p changePlan) render() string {
	var out strings.Builder
	fmt.Fprintf(&out, "Permit · change set %s\n%s in %s\nSession %s · proposed %s\n",
		p.ID, p.Agent, strconv.QuoteToASCII(p.Workspace), p.Session, p.Created.Format(time.RFC3339))
	p.renderScopes(&out)
	fmt.Fprintln(&out, "\nOne decision covers all targets in this order. The original session must stay open.")
	for i, x := range p.Steps {
		s := x.Spec
		fmt.Fprintf(&out, "\n%d. %s\n", i+1, s.target())
		unit := "replicas"
		if s.Platform == "ecs" {
			unit = "desired tasks"
		}
		if s.Count != nil {
			fmt.Fprintf(&out, "   %s  %d -> %d (%+d)\n", unit, x.Before, *s.Count, *s.Count-x.Before)
			switch {
			case *s.Count == 0:
				fmt.Fprintln(&out, "   WARNING · Scaling to zero stops every instance and requires separate confirmation.")
			case *s.Count < x.Before:
				fmt.Fprintln(&out, "   Fewer instances can reduce availability.")
			case *s.Count > x.Before:
				fmt.Fprintln(&out, "   More instances can increase recurring costs.")
				if x.zeroDirection(false) == "rollback" {
					fmt.Fprintln(&out, "   WARNING · Rollback to zero stops every instance and requires separate confirmation.")
				}
			}
		} else {
			fmt.Fprintf(&out, "   %s  %d (unchanged)\n", unit, x.Before)
		}
		if s.Version != "" {
			label := "task definition"
			if s.Platform == "kube" {
				label = "image for " + s.Container
			}
			fmt.Fprintf(&out, "   %s  %s -> %s\n", label, strconv.QuoteToASCII(x.Current), strconv.QuoteToASCII(s.Version))
			if s.Platform == "ecs" {
				fmt.Fprintln(&out, "   Replaces the full task revision. Check its environment, secrets, resources and commands separately.")
			}
		} else {
			if s.Platform == "ecs" {
				fmt.Fprintf(&out, "   task definition  %s (unchanged)\n", strconv.QuoteToASCII(x.Current))
			}
			if s.Restart {
				fmt.Fprintln(&out, "   Trigger a new rollout of the current version.")
			}
		}
		for _, detail := range x.Details {
			fmt.Fprintf(&out, "   %s\n", strconv.Quote(detail))
		}
	}
	fmt.Fprintln(&out, "\nRollouts can disrupt service and add cost. Image tags can move. A digest pins image content.")
	p.renderChecks(&out)
	p.renderRecovery(&out)
	fmt.Fprintf(&out, "Plan SHA-256  %s\n", changeDigest(p))
	return out.String()
}

// Invoked only by the host CLI on an interactive terminal. Neither the
// agent's command stream nor its writable request directory is consulted.
func reviewChange(home, id string, in io.Reader, w io.Writer) error {
	p, err := pendingReview(home, id)
	if err != nil {
		return err
	}
	challenge := "approve " + id[len(id)-6:]
	if _, err = fmt.Fprintf(w, "%s\nType %q to apply, reject [feedback], revise FEEDBACK, or Enter to defer.\n> ", p.render(), challenge); err != nil {
		return err
	}
	reader := decisionReader(in)
	line, err := reader.ReadString('\n')
	if err != nil {
		return errors.New("No decision recorded. Expected a complete line")
	}
	line = strings.TrimSuffix(line, "\n")
	if line == "" {
		return nil
	}
	d := changeDecision{ID: id, Digest: changeDigest(p)}
	if line == challenge {
		d.Choice = "approve"
		d.ConfirmedZero, err = p.confirmZero(reader, w, nil)
		if err != nil {
			return err
		}
	} else {
		d.Choice, d.Feedback, _ = strings.Cut(line, " ")
		if d.Choice == "approve" || !d.valid() {
			return errors.New("No decision recorded. Check the approval code or use up to 240 printable ASCII characters of feedback")
		}
	}
	current, err := pendingReview(home, id)
	if err != nil || changeDigest(current) != d.Digest {
		return errReview
	}
	// Exclusive publication means a second reviewer cannot replace a decision.
	if writeGrant(home, "decision", id, d) != nil {
		return errors.New("Could not publish decision. Check whether another reviewer already decided")
	}
	_, err = fmt.Fprintf(w, "Decision submitted. Check permit changes status %s for the outcome.\n", id)
	return err
}

func decisionReader(in io.Reader) *bufio.Reader {
	return bufio.NewReader(io.LimitReader(in, 320*(maxChangeSteps+1)))
}

// Stopping a workload must be explicit, including a return to zero during
// approved recovery. A group approval code cannot satisfy these challenges.
func (x changePreview) zeroDirection(manual bool) string {
	if !manual && x.Spec.Count != nil && *x.Spec.Count == 0 {
		return "apply"
	}
	if back, ok := x.inverse(); ok && back.Count != nil && *back.Count == 0 {
		return "rollback"
	}
	return ""
}

func (p changePlan) requiresZero() bool {
	for _, x := range p.Steps {
		if x.zeroDirection(false) != "" {
			return true
		}
	}
	return false
}

func (p changePlan) confirmZero(reader *bufio.Reader, w io.Writer, review rollbackReview) (bool, error) {
	confirmed := false
	for i, x := range p.Steps {
		if review != nil && review[i] == "" {
			continue
		}
		direction := x.zeroDirection(review != nil)
		if direction == "" {
			continue
		}
		challenge := "scale-to-zero " + x.Spec.target()
		if _, err := fmt.Fprintf(w, "WARNING · %s would stop every instance of %s.\nType %q to confirm this target, or Enter to cancel the entire decision.\n> ", direction, x.Spec.target(), challenge); err != nil {
			return false, err
		}
		line, err := reader.ReadString('\n')
		if err != nil || line != challenge+"\n" {
			return false, errors.New("No decision recorded. Scaling to zero requires a separate confirmation for each target")
		}
		confirmed = true
	}
	return confirmed, nil
}
