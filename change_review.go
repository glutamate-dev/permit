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

// A killed broker cannot run its normal cleanup. Retire only private review
// records that are past the maximum lifetime, including orphan decisions.
func pruneReviews(home string, now time.Time) {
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
			st, err := os.Lstat(path)
			if err != nil || !st.Mode().IsRegular() || !st.ModTime().Before(now.Add(-changeLifetime)) {
				continue
			}
			if kind == "change" {
				var p changePlan
				if readGrant(home, kind, id, &p) != nil || p.ID != id || !p.valid() || now.Before(p.Expires) {
					continue
				}
			} else {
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
		!slices.Contains(launchers, p.Agent) || p.Created.IsZero() || !p.Expires.Equal(p.Created.Add(changeLifetime)) ||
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
	if !changeID.MatchString(d.ID) || !kubeDigest.MatchString(d.Digest) || len(d.Feedback) > 240 {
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
	if !changeID.MatchString(id) || readGrant(home, "change", id, &p) != nil || p.ID != id || !p.valid() ||
		!time.Now().Before(p.Expires) {
		return changePlan{}, errReview
	}
	dir, err := historyDir(home, false)
	if err != nil || dir == "" {
		return changePlan{}, errReview
	}
	f, err := openJournal(filepath.Join(dir, p.Session))
	if err != nil {
		return changePlan{}, errReview
	}
	defer f.Close()
	if !errors.Is(syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB), syscall.EWOULDBLOCK) {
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
		if _, err = fmt.Fprintf(w, "%s  %s  %s  %d targets  expires %s\n", p.ID, p.Agent, strconv.QuoteToASCII(filepath.Base(p.Workspace)), len(p.Steps), p.Expires.Format(time.RFC3339)); err != nil {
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

func (p changePlan) render() string {
	var out strings.Builder
	fmt.Fprintf(&out, "Permit · change set %s\n%s in %s\nSession %s · expires %s\n",
		p.ID, p.Agent, strconv.QuoteToASCII(p.Workspace), p.Session, p.Expires.Format(time.RFC3339))
	p.renderScopes(&out)
	fmt.Fprintln(&out, "\nOne decision covers all targets in this order.")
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
				fmt.Fprintln(&out, "   WARNING · scale to zero stops every instance.")
			case *s.Count < x.Before:
				fmt.Fprintln(&out, "   Fewer instances can reduce availability.")
			case *s.Count > x.Before:
				fmt.Fprintln(&out, "   More instances can increase recurring costs.")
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
	fmt.Fprintln(&out, "A successful write confirms API acceptance only. Check readiness separately.")
	p.renderRecovery(&out)
	if p.ECS != nil {
		fmt.Fprintln(&out, "ECS has no conditional update. State can change between the last check and the write.")
	}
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
	line, err := bufio.NewReader(io.LimitReader(in, 300)).ReadString('\n')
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
