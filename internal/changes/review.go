package changes

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/kube"
	"github.com/glutamate-dev/permit/internal/policy"
)

func (p Plan) Valid() bool {
	if !p.current() || p.AccessDigest != "" && !policy.DigestPattern.MatchString(p.AccessDigest) || !IDPattern.MatchString(p.ID) || !policy.JournalName.MatchString(p.Session) || !filepath.IsAbs(p.Workspace) ||
		!slices.Contains(policy.Launchers, p.Agent) || p.Created.IsZero() ||
		len(p.Steps) < 1 || len(p.Steps) > MaxSteps {
		return false
	}
	if k := p.Kube; k != nil && (!policy.GrantName.MatchString(k.Grant) || !kube.ContextName.MatchString(k.Context) ||
		!kube.Label.MatchString(k.Namespace) || !policy.DigestPattern.MatchString(k.Fingerprint) || k.Created.IsZero()) {
		return false
	}
	if a := p.ECS; a != nil && !a.CanPropose() {
		return false
	}
	seen := map[string]bool{}
	for _, step := range p.Steps {
		s := step.Spec
		if !s.Valid() || seen[s.Target()] || step.Before < 0 ||
			!policy.DigestPattern.MatchString(step.State) || !policy.DigestPattern.MatchString(step.Target) {
			return false
		}
		switch s.Platform {
		case "ecs":
			if p.ECS == nil || !policy.DigestPattern.MatchString(step.Primary) {
				return false
			}
		case "kube":
			if p.Kube == nil {
				return false
			}
		default:
			return false
		}
		seen[s.Target()] = true
	}
	return true
}

func (d Decision) Valid() bool {
	if d.Schema != PlanSchema || !IDPattern.MatchString(d.ID) || !policy.DigestPattern.MatchString(d.Digest) {
		return false
	}
	if len(d.Feedback) > 240 || !validConfirmations(d.ConfirmedZero) || len(d.ConfirmedZero) > 0 && d.Choice != "approve" {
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

func (p Plan) RenderScopes(out *strings.Builder) {
	fmt.Fprintf(out, "Request %s · %s v%d · %s\n", p.Request, p.Rule.ID, p.Rule.Revision, p.Rule.Source)
	fmt.Fprintf(out, "Effective policy %s\n", p.PolicyDigest)
	if p.AccessDigest != "" {
		fmt.Fprintf(out, "Session access %s\n", p.AccessDigest)
	}
	for _, ref := range p.Strategies {
		fmt.Fprintf(out, "Strategy · %s v%d\n", ref.ID, ref.Revision)
	}
	if k := p.Kube; k != nil {
		fmt.Fprintf(out, "Kubernetes · grant %s · context %s · namespace %s\n", k.Grant, k.Context, k.Namespace)
	}
	if a := p.ECS; a != nil {
		fmt.Fprintf(out, "ECS · account %s · region %s · cluster %s\nAWS profile %s · role %s\n", a.Account, a.Region, a.Cluster, a.Profile, a.RoleID)
	}
}

func (p Plan) RenderChecks(out *strings.Builder) {
	fmt.Fprintln(out, "\nBefore each write · Verify access, resource identity, version and scale. Degraded workloads are eligible.")
	fmt.Fprintf(out, "After each write · Read back the exact change and wait up to %d minutes for readiness before proceeding.\n", int(ReadinessTimeout/time.Minute))
	if p.Kube != nil {
		kubeStrategy, _ := StrategyFor("kube")
		fmt.Fprintln(out, "   Kubernetes ·", kubeStrategy.Ready)
	}
	if p.ECS != nil {
		ecsStrategy, _ := StrategyFor("ecs")
		fmt.Fprintln(out, "   ECS ·", ecsStrategy.Ready)
		fmt.Fprintln(out, "   ECS has no conditional update. State can change between the last check and the write.")
	}
}

func (p Plan) Render() string {
	var out strings.Builder
	fmt.Fprintf(&out, "Permit · change set %s\n%s in %s\nSession %s · proposed %s\n",
		p.ID, p.Agent, strconv.QuoteToASCII(p.Workspace), p.Session, p.Created.Format(time.RFC3339))
	p.RenderScopes(&out)
	fmt.Fprintln(&out, "\nOne decision covers all targets in this order. The original session must stay open.")
	for i, x := range p.Steps {
		s := x.Spec
		fmt.Fprintf(&out, "\n%d. %s\n", i+1, s.Target())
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
				if x.ZeroDirection(false) == "rollback" {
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
	p.RenderChecks(&out)
	p.RenderRecovery(&out)
	fmt.Fprintf(&out, "Plan SHA-256  %s\n", Digest(p))
	return out.String()
}

func DecisionReader(in io.Reader) *bufio.Reader {
	return bufio.NewReader(io.LimitReader(in, 320*(MaxSteps+1)))
}

// Stopping a workload must be explicit, including a return to zero during
// approved recovery. A group approval code cannot satisfy these challenges.
func (x Preview) ZeroDirection(manual bool) string {
	if !manual && x.Spec.Count != nil && *x.Spec.Count == 0 {
		return "apply"
	}
	if back, ok := x.Inverse(); ok && back.Count != nil && *back.Count == 0 {
		return "rollback"
	}
	return ""
}

func (p Plan) ZeroTargets(review RollbackReview) []Confirmation {
	var required []Confirmation
	for i, x := range p.Steps {
		if review != nil && review[i] == "" {
			continue
		}
		direction := x.ZeroDirection(review != nil)
		if direction == "" {
			continue
		}
		required = append(required, Confirmation{Target: x.Spec.Target(), Direction: direction})
	}
	return required
}

func (p Plan) ConfirmZero(reader *bufio.Reader, w io.Writer, review RollbackReview) ([]Confirmation, error) {
	required := p.ZeroTargets(review)
	for _, x := range required {
		challenge := "scale-to-zero " + x.Target
		if _, err := fmt.Fprintf(w, "WARNING · %s would stop every instance of %s.\nType %q to confirm this target, or Enter to cancel the entire decision.\n> ", x.Direction, x.Target, challenge); err != nil {
			return nil, err
		}
		line, err := reader.ReadString('\n')
		if err != nil || line != challenge+"\n" {
			return nil, errors.New("No decision recorded. Scaling to zero requires a separate confirmation for each target")
		}
	}
	return required, nil
}
