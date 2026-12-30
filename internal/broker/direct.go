package broker

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/settings"
)

// Answer serves one request of an agent outside a session. The checkout's
// switches apply exactly as they do inside one.
func Answer(ctx context.Context, home, cwd, caller string, args []string) ([]byte, error) {
	g := settings.LoadAccess(home, cwd)
	return answer(&clients{ctx: ctx, home: home}, g, cwd, caller, args)
}

func answer(c *clients, g access.Grants, cwd, caller string, args []string) ([]byte, error) {
	info := audit.SessionInfo{Agent: caller, Effective: audit.Evidence(g.Rules("session"))}
	if g.AWS != nil {
		info.Account, info.Region = g.AWS.Account[8:], g.AWS.Region
	}
	j, err := audit.OpenDirect(c.home, cwd, info)
	if err != nil {
		return nil, err
	}
	defer j.Close(false)
	return binding{ctx: c.ctx, load: func() access.Grants { return g }, clients: c}.handle(args, j)
}

// RunDirect runs the real AWS CLI for a person, with their own login and
// terminal. History gets the name of the command and whether it succeeded.
// confirm is asked before anything that can change AWS.
func RunDirect(home, cwd string, c commands.Command, args []string, confirm func() error) error {
	cli, err := awscli.TrustedCLI()
	if err != nil {
		return err
	}
	return runDirect(home, cwd, cli, c, args, confirm)
}

func runDirect(home, cwd, cli string, c commands.Command, args []string, confirm func() error) error {
	run := func() error { return attached(cli, args) }
	change := c.Class.Changes()
	j, err := audit.OpenDirect(home, cwd, audit.SessionInfo{Agent: "person", Effective: audit.Evidence(aws.DirectRules())})
	if err != nil {
		if change {
			return err
		}
		// A full disk must not lock a person out of reading or signing in.
		os.Stderr.WriteString("Permit could not record this command\n")
		return run()
	}
	defer j.Close(false)
	var refused error
	if change {
		refused = confirm()
	}
	t, err := j.Begin(aws.DirectDecision(c, refused), nil)
	if err != nil {
		return err
	}
	out := audit.Outcome{Status: "ok"}
	err = t.Call(aws.DirectAction(c), run)
	if err != nil {
		out.Status = audit.Result(err)
	}
	if writeErr := t.Finish(out); writeErr != nil && err == nil {
		return errors.New("The command ran, but Permit could not record its outcome")
	}
	return err
}

func attached(cli string, args []string) error {
	cmd := exec.Command(cli, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	// The CLI's prompt mode would let a different command run than the one
	// that was checked and recorded.
	cmd.Env = append(os.Environ(), "AWS_CLI_AUTO_PROMPT=off")
	// Ctrl-C reaches the CLI too. Stay to record how it ended.
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)
	defer signal.Stop(interrupts)
	return cmd.Run()
}

// Plain runs the AWS CLI for help or a version. There is nothing to record.
func Plain(args []string) error {
	cli, err := awscli.TrustedCLI()
	if err != nil {
		return err
	}
	return attached(cli, args)
}
