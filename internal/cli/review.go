package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"
	"unicode"

	"golang.org/x/sys/unix"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/guide"
	"github.com/glutamate-dev/permit/internal/request"
	"github.com/glutamate-dev/permit/internal/store"
	"github.com/glutamate-dev/permit/internal/tofu"
)

var errTerminal = errors.New("Run this in your own terminal. Permit asks you there")

// terminal is where the person sits, even if the output goes elsewhere.
func terminal() (*os.File, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errTerminal
	}
	return tty, nil
}

// question reads one line. Keys that were typed before the question do not
// count.
func question(tty io.ReadWriter, text string) string {
	return prompt(tty, bufio.NewReader(tty), text)
}

func prompt(tty io.ReadWriter, input *bufio.Reader, text string) string {
	if f, ok := tty.(*os.File); ok {
		input.Reset(tty)
		unix.IoctlSetPointerInt(int(f.Fd()), unix.TIOCFLUSH, unix.TCIFLUSH)
	}
	fmt.Fprint(tty, text)
	line, err := input.ReadSlice('\n')
	if err != nil || len(line) > 1024 {
		return ""
	}
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, string(line)))
}

func yes(answer string) bool {
	return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes")
}

func review(home string, waiting []request.Request) error {
	tty, err := terminal()
	if err != nil {
		return err
	}
	defer tty.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	h := broker.NewHost(home)
	for i, r := range waiting {
		if i > 0 {
			fmt.Fprintln(tty)
		}
		if len(waiting) > 1 {
			fmt.Fprintf(tty, "%d of %d\n", i+1, len(waiting))
		}
		if err := decide(ctx, tty, h, r); err != nil {
			fmt.Fprintln(tty, err)
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil
}

// host is what a review needs. Tests replace it.
type host interface {
	Settings() (store.Settings, error)
	Identify(ctx context.Context, profile, region string) (aws.Profile, error)
	Approve(ctx context.Context, shown request.Request, identity aws.Profile) (request.Request, error)
	Decline(id, note string) error
}

// decide shows one request in full and carries out the answer.
func decide(ctx context.Context, tty io.ReadWriter, h host, r request.Request) error {
	set, err := h.Settings()
	if err != nil {
		return err
	}
	by := r.Agent
	if by == "claude" || by == "codex" {
		by = map[string]string{"claude": "Claude", "codex": "Codex"}[by]
	}
	fmt.Fprintf(tty, "%s · %s · %s\n\n", r.ID, by, ago(time.Since(r.Created)))
	line := func(name, value string) { fmt.Fprintf(tty, "  %-10s %s\n", name, guide.Escape(value)) }
	var identity aws.Profile
	word, ask := "", "Approve?"
	switch r.Kind {
	case request.Connect:
		fmt.Fprintf(tty, "Agents could read with your AWS profile %s\n\n", r.Profile)
		if identity, err = h.Identify(ctx, r.Profile, r.Region); err != nil {
			return errors.New("Cannot check the profile: " + err.Error())
		}
		line("Account", identity.Account)
		line("Role", roleOf(identity))
		line("Region", identity.Region+" unless the agent names another one")
		ask = "Connect it?"
	case request.Disconnect:
		fmt.Fprintf(tty, "Stop reading with your AWS profile %s\n\n", r.Profile)
	case request.Allow:
		fmt.Fprint(tty, "Let agents run these reads without asking from now on\n\n")
		for _, name := range r.Names {
			c, _ := commands.Lookup(strings.Fields(name))
			line("aws "+name, c.Class.Meaning())
		}
		ask = "Allow it for every session?"
	case request.Deny:
		fmt.Fprint(tty, "Never run these commands for agents\n\n")
		for _, name := range r.Names {
			line("aws "+name, "")
		}
	case request.Directory:
		showPlace(tty, set, *r.Place)
	case request.Command:
		c, _ := commands.Lookup(r.Args)
		fmt.Fprintf(tty, "%s\n", command(r.Args))
		line("Effect", "aws "+c.Name+" "+c.Class.Meaning())
		showLogin(line, set, r.Profile, r.Region)
		if c.Class.Changes() {
			line("Checks", "No live comparison or automatic confirmation for this command")
		}
		switch c.Class {
		case commands.Delete:
			word = "delete"
		case commands.Access:
			word = "access"
		case commands.Configuration:
			line("Note", "If OpenTofu manages this, change it there. Its next run would undo this")
		}
		ask = "Run it once?"
	case request.ChangeSet:
		return decideSteps(ctx, tty, h, set, r)
	case request.Plan:
		c := r.Changes
		fmt.Fprintf(tty, "%s\n%s\n\n", c.Plan.Text(), c.Plan.Summary())
		line("Directory", place(c.Place))
		line("State", c.Target.Backend.Text())
		profile := r.Profile
		if c.ApplyWith != "" {
			profile = c.ApplyWith
		}
		showLogin(line, set, profile, "")
		if n := c.Plan.Destroys(); n > 0 {
			word = fmt.Sprintf("destroy %d", n)
		}
		ask = "Apply it?"
	default:
		return errors.New("unknown request")
	}
	if r.Reason != "" {
		line("Reason", r.Reason)
	}
	options := " [y] yes  [n] no, with a note if you like  [Enter] later: "
	if word != "" {
		options = " Type " + word + " to approve, n to decline, Enter for later: "
	}
	answer := question(tty, "\n"+ask+options)
	return respond(ctx, tty, h, r, identity, word, answer)
}

func respond(ctx context.Context, tty io.ReadWriter, h host, r request.Request, identity aws.Profile, word, answer string) error {
	switch first, note, _ := strings.Cut(answer, " "); {
	case word == "" && yes(answer), word != "" && answer == word:
		if r.Kind == request.Command || r.Kind == request.Plan || r.Kind == request.ChangeSet {
			fmt.Fprintln(tty, "Running")
		}
		final, err := h.Approve(ctx, r, identity)
		if final.Answer != "" {
			fmt.Fprintf(tty, "%s\n", guide.Escape(final.Answer))
		}
		return err
	case strings.EqualFold(first, "n") || strings.EqualFold(first, "no"):
		if err := h.Decline(r.ID, strings.TrimSpace(note)); err != nil {
			return err
		}
		fmt.Fprintln(tty, "Declined. The agent will see that")
	default:
		fmt.Fprintln(tty, "Still waiting. Nothing was run")
	}
	return nil
}

func roleOf(p aws.Profile) string {
	if p.Role == "" {
		return "none, this is a user or root login"
	}
	return p.Role
}

func showLogin(line func(string, string), set store.Settings, name, region string) {
	p, err := set.Connected(name)
	if err != nil {
		line("Profile", name+" (no longer connected)")
		return
	}
	if region == "" {
		region = p.Region
	}
	line("Account", p.Account+" · "+region)
	line("Profile", p.Name+" · role "+roleOf(p))
}

// command puts each option on its own line and formats documents.
func command(args []string) string {
	out := "  aws"
	for i, arg := range args {
		if !strings.HasPrefix(arg, "--") {
			if i > 1 && strings.Contains(out, "\n") {
				out += " " + value(arg)
			} else {
				out += " " + guide.Quote(arg)
			}
			continue
		}
		name, v, inline := strings.Cut(arg, "=")
		if out += "\n      " + guide.Quote(name); inline {
			out += "=" + value(v)
		}
	}
	return out + "\n"
}

func value(v string) string {
	if trimmed := strings.TrimSpace(v); strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var pretty bytes.Buffer
		if json.Indent(&pretty, []byte(trimmed), "      ", "  ") == nil {
			return guide.Escape(pretty.String())
		}
	}
	return guide.Quote(v)
}

func place(p request.Place) string {
	return tofu.Printable(p.Root) + " · " + tofu.Printable(p.Target.Dir)
}

func showPlace(tty io.Writer, set store.Settings, p request.Place) {
	saved, known := set.Place(p.Root, p.Target.Dir)
	title := "Use a new OpenTofu directory"
	if known {
		title = "This OpenTofu directory changed since you approved it"
	}
	providers := func(p request.Place) string {
		if len(p.Target.Providers) == 0 {
			return "none"
		}
		return strings.Join(p.Target.Providers, "\n             ")
	}
	fmt.Fprintf(tty, "%s\n\n", title)
	show := func(name, now, before string) {
		if known && now != before {
			now += "\n             was " + before
		}
		fmt.Fprintf(tty, "  %-10s %s\n", name, guide.Escape(now))
	}
	fmt.Fprintf(tty, "  %-10s %s\n", "Directory", place(p))
	before := ""
	if known {
		before = saved.Target.Backend.Text()
	}
	show("State", p.Target.Backend.Text(), before)
	show("Workspace", p.Target.Workspace, saved.Target.Workspace)
	show("Providers", providers(p), providers(saved))
	if known && providers(p) == providers(saved) && p.Target.Lock != saved.Target.Lock {
		fmt.Fprintln(tty, "             the checksums or version limits of these providers changed")
	}
	fmt.Fprintln(tty, "\n  Providers run with your AWS login, in a sandbox that reaches only AWS.")
}

func ago(d time.Duration) string {
	switch {
	case d < 2*time.Minute:
		return "just now"
	case d < 2*time.Hour:
		return fmt.Sprintf("%d minutes ago", int(d.Minutes()))
	}
	return fmt.Sprintf("%d hours ago", int(d.Hours()))
}
