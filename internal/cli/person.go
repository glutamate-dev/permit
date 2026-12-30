package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/guide"
	"github.com/glutamate-dev/permit/internal/install"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/store"
)

// overview is permit without arguments.
func overview(home string) error {
	system, err := install.Here()
	if err != nil {
		return err
	}
	parts, on := system.Check()
	if !on {
		fmt.Println("Permit is off, so agents have your full AWS access.\nProtect every Claude Code and Codex session on this Mac with: permit on")
		return nil
	}
	s := store.Store{Home: home}
	waiting, err := s.Waiting()
	if err != nil {
		return err
	}
	if len(waiting) > 0 {
		return review(home, waiting)
	}
	return status(os.Stdout, s, parts)
}

func status(w io.Writer, s store.Store, parts []install.Part) error {
	line := func(name, value string) { fmt.Fprintf(w, "  %-14s %s\n", name, value) }
	fmt.Fprint(w, "Permit is on. Nothing is waiting for you.\n\n")
	for _, p := range parts {
		mark := ""
		if !p.OK {
			mark = "! "
		}
		line(p.Name, mark+p.State)
	}
	set, err := s.Settings()
	if err != nil {
		return err
	}
	fmt.Fprintln(w)
	for i, p := range set.Profiles {
		name := ""
		if i == 0 {
			name = "Reads with"
		}
		line(name, fmt.Sprintf("%s · account %s · %s · role %s", p.Name, p.Account, p.Region, roleOf(p)))
	}
	if len(set.Profiles) == 0 {
		line("Reads with", "nothing yet. Connect a profile: permit ask connect NAME")
	}
	if len(set.Allow) > 0 {
		line("Also allowed", strings.Join(set.Allow, ", "))
	}
	if len(set.Deny) > 0 {
		line("Switched off", strings.Join(set.Deny, ", "))
	}
	events, _, err := s.Events(time.Now().Add(-24 * time.Hour))
	if err != nil {
		return err
	}
	count := func(kinds ...string) (n int) {
		for _, e := range events {
			if slices.Contains(kinds, e.Kind) {
				n++
			}
		}
		return n
	}
	line("Last 24 hours", fmt.Sprintf("%d reads, %d refused, %d approved", count("read"), count("refused"), count("approved")))
	return nil
}

func turnOn(args []string) error {
	if len(args) > 0 {
		return policy.UsageError("usage: permit on")
	}
	system, err := install.Here()
	if err != nil {
		return err
	}
	tty, err := terminal()
	if err != nil {
		return err
	}
	defer tty.Close()
	fmt.Fprint(tty, "Permit protects every Claude Code and Codex session on this Mac.\nAgents can read AWS, and ask you before each change. It adds:\n\n")
	for _, a := range system.Added() {
		fmt.Fprintf(tty, "  %s\n      %s\n", a[0], a[1])
	}
	if !yes(question(tty, "\npermit off removes all of it. Continue? [y/N] ")) {
		return policy.Denied("Nothing was changed")
	}
	if err := system.On(); err != nil {
		return fmt.Errorf("%w\nPermit is only partly on. Run permit on again, or permit off", err)
	}
	if err := connectFirst(context.Background(), tty, broker.NewHost(system.Home)); err != nil {
		fmt.Fprintln(tty, err)
	}
	fmt.Fprintln(tty, "\nPermit is on. Open a new terminal and start claude or codex as usual.\nSessions, editors and background agents that run already stay unprotected until you restart them.")
	return nil
}

// connectFirst offers to connect a profile if there is none.
func connectFirst(ctx context.Context, tty io.ReadWriter, h broker.Host) error {
	set, err := h.Settings()
	if err != nil || len(set.Profiles) > 0 {
		return err
	}
	names, err := h.Profiles(ctx)
	if err != nil {
		return err
	}
	if len(names) == 0 {
		return errors.New("\nThere is no AWS profile on this Mac yet. Set one up with aws configure sso, then: permit ask connect NAME")
	}
	fmt.Fprintf(tty, "\nWhich AWS profile may agents read with? One with a read-only role is best.\n  %s\n", strings.Join(names, ", "))
	name := question(tty, "Profile, or Enter for later: ")
	if name == "" {
		return nil
	}
	if !slices.Contains(names, name) {
		return errors.New("There is no profile " + strconv.Quote(name) + ". Connect one later with: permit ask connect NAME")
	}
	region := h.Region(ctx, name)
	if region == "" {
		region = question(tty, "Region, such as eu-central-1: ")
	}
	if !commands.ValidRegion(region) {
		return errors.New("This is not a region. Connect the profile later with: permit ask connect " + name + " --region REGION")
	}
	p, err := h.Identify(ctx, name, region)
	if err != nil {
		return err
	}
	fmt.Fprintf(tty, "\n  Account    %s\n  Role       %s\n  Region     %s\n", p.Account, roleOf(p), p.Region)
	if !yes(question(tty, "\nConnect it? [y/N] ")) {
		return errors.New("Not connected")
	}
	if err := h.Record(store.Event{Kind: "approved", Agent: "you", Profile: name, Command: "connect the profile " + name}); err != nil {
		return err
	}
	return h.Connect(p)
}

func turnOff(args []string) error {
	if len(args) > 0 {
		return policy.UsageError("usage: permit off")
	}
	system, err := install.Here()
	if err != nil {
		return err
	}
	tty, err := terminal()
	if err != nil {
		return err
	}
	defer tty.Close()
	if !yes(question(tty, "From now on, agents have your full AWS access again. Switch Permit off? [y/N] ")) {
		return policy.Denied("Nothing was changed")
	}
	if err := system.Off(); err != nil {
		return err
	}
	fmt.Fprintln(tty, "Permit is off. Your settings and history stay in "+store.Dir(system.Home)+". Delete that folder if you no longer need them.")
	return nil
}

func showLog(home string, args []string) error {
	days := 7
	if len(args) == 1 {
		days, _ = strconv.Atoi(args[0])
	}
	if len(args) > 1 || days < 1 || days > 400 {
		return policy.UsageError("usage: permit log [DAYS]")
	}
	events, damaged, err := store.Store{Home: home}.Events(time.Now().AddDate(0, 0, -days))
	if err != nil {
		return err
	}
	return printLog(os.Stdout, events, damaged)
}

func printLog(w io.Writer, events []store.Event, damaged int) error {
	for _, e := range events {
		what := e.Command
		if e.Kind == "read" || e.Kind == "refused" {
			what = "aws " + what
		}
		for _, more := range []string{e.Profile, e.Request, e.Reason} {
			if more != "" {
				what += " · " + more
			}
		}
		if _, err := fmt.Fprintf(w, "%s  %-8s  %-8s  %s\n", e.At.Local().Format("2 Jan 15:04"), e.Agent, e.Kind, guide.Escape(what)); err != nil {
			return err
		}
	}
	if len(events) == 0 {
		fmt.Fprintln(w, "Nothing happened in this time.")
	}
	if damaged > 0 {
		fmt.Fprintf(w, "%d lines of the history are damaged.\n", damaged)
	}
	return nil
}
