package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/console"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
)

func local(args []string) error {
	return LaunchLocal(args, io.Discard)
}

func LaunchLocal(args []string, audit io.Writer) error {
	flags := flag.NewFlagSet("local", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	save := flags.Bool("save", false, "save settings for this checkout")
	show := flags.Bool("show", false, "show local settings")
	var s aws.Scope
	flags.StringVar(&s.Preset, "preset", "", "ecs-diagnostics (default) or aws-metadata")
	flags.StringVar(&s.Deny, "deny", "", "comma-separated AWS rule IDs to disable")
	flags.StringVar(&s.Profile, "profile", "", "trusted named AWS profile")
	flags.StringVar(&s.Account, "account", "", "expected AWS account")
	flags.StringVar(&s.Region, "region", "", "AWS region")
	flags.StringVar(&s.Cluster, "cluster", "", "ECS cluster name")
	flags.StringVar(&s.RoleID, "role-id", "", "expected STS assumed-role ID without session name")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Println(session.Usage)
		return nil
	} else if err != nil {
		return errors.New(session.Usage)
	}
	home, cwd, err := session.LocalPaths()
	if err != nil {
		return err
	}
	var disabled bool
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "save", "show":
			if f.Value.String() == "false" {
				disabled = true
			}
		}
	})
	if disabled {
		return errors.New(session.Usage)
	}
	s.Cluster = aws.LocalCluster(s.Cluster)
	if *save || *show {
		if flags.NArg() != 0 || *show && flags.NFlag() != 1 {
			return errors.New(session.Usage)
		}
		if *save {
			s, err = settings.Checkout(home, cwd, &s)
		} else {
			s, err = settings.LaunchScope(home, cwd)
		}
		if err != nil {
			return err
		}
		fmt.Printf("Permit local profile %s · account …%s · region %s · ECS %s · %s\n", s.Profile, s.Account[8:], s.Region, aws.ClusterLabel(s.Cluster), s.PinLabel())
		fmt.Printf("Preset · %s\n", s.Summary())
		if s.Deny != "" {
			fmt.Printf("Disabled · %s\n", s.Deny)
		}
		return nil
	}
	agent := flags.Arg(0)
	if agent == "" {
		return errors.New(session.Usage)
	}
	forward, err := session.AgentArgs(agent, flags.Args()[1:])
	if err != nil {
		return err
	}
	// Help/version probes still use the sandbox. They need no credentials,
	// identity checks or history, even in a checkout with no scope yet.
	if len(forward) == 1 && slices.Contains([]string{"--version", "--help", "-h"}, forward[0]) && flags.NFlag() == 0 {
		if err := session.CheckWorkspace(home, cwd); err != nil {
			return err
		}
		dir, err := os.MkdirTemp("/private/tmp", "permit-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		cmd, err := session.Build(agent, forward, dir, home, cwd, session.Options{})
		if err != nil {
			return err
		}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		return cmd.Run()
	}
	if err = session.CheckWorkspace(home, cwd); err != nil {
		return err
	}
	var fixed *aws.Scope
	if flags.NFlag() != 0 {
		if err := s.ValidateLocal(); err != nil {
			return errors.New(session.Usage)
		}
		fixed = &s
	} else {
		_, found, err := settings.ReadAccess(home, cwd)
		if err != nil {
			return err
		}
		if !found && len(forward) == 0 && session.Interactive() {
			c, err := console.FirstAccess(home, cwd, agent)
			if err != nil {
				return err
			}
			if err := c.Run(); err != nil {
				return err
			}
			if !c.Ready {
				return errors.New("setup cancelled · no session started")
			}
		} else if _, err := checkoutAccess(home, cwd); err != nil {
			// Nothing but an unusable AWS scope is on.
			return err
		}
	}
	return broker.RunSession(home, cwd, agent, forward, audit, fixed)
}
