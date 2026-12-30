package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"
	"unicode"

	"github.com/glutamate-dev/permit/internal/aws/mask"
	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/tofu"
)

const (
	planUsage  = "usage: permit plan [DIRECTORY] [--reason TEXT] [--var-file FILE]... [--json]"
	applyUsage = "usage: permit apply PLAN [--profile NAME]"
)

var errInSession = policy.Denied("OpenTofu plans do not work inside a Permit session yet. Describe the change to the operator")

func parsePlan(args []string) (r broker.PlanRequest, asJSON bool, err error) {
	usage := policy.UsageError(planUsage)
	r.Dir = "."
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		name, value, inline := strings.Cut(args[i], "=")
		if !strings.HasPrefix(name, "--") {
			if seen["directory"] || args[i] == "" || strings.HasPrefix(name, "-") {
				return r, false, usage
			}
			r.Dir, seen["directory"] = args[i], true
			continue
		}
		if name == "--json" && !inline {
			asJSON = true
			continue
		}
		if !inline {
			if i++; i >= len(args) {
				return r, false, usage
			}
			value = args[i]
		}
		switch {
		case name == "--var-file" && value != "":
			r.Variables = append(r.Variables, value)
		case name == "--reason" && !seen[name]:
			seen[name] = true
			value = strings.TrimSpace(value)
			if value == "" || len(value) > 500 || strings.ContainsFunc(value, func(c rune) bool { return !unicode.IsPrint(c) }) {
				return r, false, policy.UsageError("use one line of up to 500 characters for --reason")
			}
			r.Reason = mask.String(value)
		default:
			return r, false, usage
		}
	}
	return r, asJSON, nil
}

// host identifies who runs a command outside a session.
func host() (broker.Tofu, *os.File, error) {
	if ipc.ClientDir() != "" {
		return broker.Tofu{}, nil, errInSession
	}
	home, cwd, err := session.LocalPaths()
	if err != nil {
		return broker.Tofu{}, nil, err
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	return broker.Tofu{Home: home, Cwd: cwd, Caller: session.Caller(err == nil)}, tty, nil
}

func planCommand(args []string, w, progress io.Writer) error {
	r, asJSON, err := parsePlan(args)
	if err != nil {
		return err
	}
	h, tty, err := host()
	if err != nil {
		return err
	}
	if tty != nil {
		defer tty.Close()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	fmt.Fprintln(progress, "Planning. This changes nothing")
	p, err := h.Plan(ctx, r, func(t broker.TargetReview) error { return approveTarget(tty, t) })
	if err != nil {
		return err
	}
	return printPlan(w, p, h.Caller, asJSON)
}

func printPlan(w io.Writer, p settings.TofuPlan, caller string, asJSON bool) error {
	changes := p.Changes
	if caller != session.Person {
		changes = changes.ForAgent()
	}
	if asJSON {
		out := struct {
			ID      string `json:"id,omitempty"`
			Summary string `json:"summary"`
			tofu.Plan
			Next string `json:"next,omitempty"`
		}{ID: p.ID, Summary: changes.Summary(), Plan: changes}
		if p.ID != "" {
			out.Next = "Ask the operator to run permit apply " + p.ID
		}
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		return enc.Encode(out)
	}
	if p.ID == "" {
		_, err := fmt.Fprintln(w, changes.Summary())
		return err
	}
	next := "Apply it within a day with\n  permit apply " + p.ID
	if caller != session.Person {
		next = "Ask the operator to review and run\n  permit apply " + p.ID
	}
	_, err := fmt.Fprintf(w, "%s\n%s\n%s\n", changes.Text(), changes.Summary(), next)
	return err
}

func approveTarget(tty io.ReadWriter, r broker.TargetReview) error {
	was := func(now, before string) string {
		if r.Saved == nil || now == before {
			return now
		}
		return now + "\n             was " + before
	}
	saved := tofu.Target{}
	title := "This OpenTofu directory is new to Permit"
	if r.Saved != nil {
		saved, title = *r.Saved, "This OpenTofu directory changed since you approved it"
	}
	list := func(t tofu.Target) string {
		if len(t.Providers) == 0 {
			return "none"
		}
		return strings.Join(t.Providers, "\n             ")
	}
	before := ""
	if r.Saved != nil {
		before = saved.Backend.Text()
	}
	fmt.Fprintf(tty, "Permit · %s\n\n  Directory  %s\n  State      %s\n  Workspace  %s\n  Providers  %s\n", title, tofu.Printable(r.Current.Dir), was(r.Current.Backend.Text(), before), was(r.Current.Workspace, saved.Workspace), was(list(r.Current), list(saved)))
	if r.Saved != nil && list(r.Current) == list(saved) && r.Current.Lock != saved.Lock {
		fmt.Fprintln(tty, "             the checksums or version limits of these providers changed")
	}
	fmt.Fprint(tty, "\nProviders run with your AWS login, in a sandbox that reaches only AWS.\nApprove this directory? [y/N] ")
	if answered(tty, "y") {
		return nil
	}
	return policy.Denied("You did not approve this directory. Nothing was run")
}

func applyCommand(args []string, w, progress io.Writer) error {
	id, profile := "", ""
	for i := 0; i < len(args); i++ {
		name, value, inline := strings.Cut(args[i], "=")
		switch {
		case name == "--profile" && profile == "":
			if !inline {
				if i++; i >= len(args) {
					return policy.UsageError(applyUsage)
				}
				value = args[i]
			}
			if profile = value; profile == "" {
				return policy.UsageError(applyUsage)
			}
		case id == "" && !strings.HasPrefix(name, "-"):
			id = args[i]
		default:
			return policy.UsageError(applyUsage)
		}
	}
	if id == "" {
		return policy.UsageError(applyUsage)
	}
	h, tty, err := host()
	if err != nil {
		return err
	}
	if tty != nil {
		defer tty.Close()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	p, err := h.Apply(ctx, id, profile, func(p settings.TofuPlan) error {
		if err := confirmPlan(tty, p); err != nil {
			return err
		}
		fmt.Fprintln(progress, "Checking that nothing changed since the plan, then applying")
		return nil
	})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "Applied · %s\n", p.Changes.Summary())
	return err
}

// confirmPlan shows everything that the approval covers. Destroying asks for
// more than a habitual y.
func confirmPlan(tty io.ReadWriter, p settings.TofuPlan) error {
	by := "you"
	if p.Caller != session.Person {
		by = p.Caller
	}
	reason := p.Reason
	if reason == "" {
		reason = "none given"
	}
	fmt.Fprintf(tty, "Permit · plan %s by %s · %s\n\n  Directory  %s\n  State      %s\n  Account    %s · %s · profile %s\n  Reason     %s\n\n%s\n%s\n",
		p.ID, by, p.Created.Local().Format("2 Jan 15:04"), tofu.Printable(p.Target.Dir), p.Target.Backend.Text(), p.Login.Account, p.Login.Region, p.Login.Profile, tofu.Printable(reason), p.Changes.Text(), p.Changes.Summary())
	answer := "y"
	if n := p.Changes.Destroys(); n > 0 {
		answer = fmt.Sprintf("destroy %d", n)
		fmt.Fprintf(tty, "Type %s to continue: ", answer)
	} else {
		fmt.Fprint(tty, "Apply these changes? [y/N] ")
	}
	if answered(tty, answer) {
		return nil
	}
	return policy.Denied("You did not confirm. Nothing was applied")
}
