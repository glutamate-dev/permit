package broker

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
)

// RunSession starts an agent with the operator's saved switches. They are
// resolved again for every request. A fixed scope serves one-off launches
// that name an AWS scope on the command line.
func RunSession(home, cwd, agent string, forward []string, log io.Writer, fixed *aws.Scope) (resultErr error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	load := func() access.Grants { return settings.LoadAccess(home, cwd) }
	if fixed != nil {
		load = func() access.Grants { return access.Grants{AWS: fixed} }
	}
	g := load()
	info := audit.SessionInfo{Provider: "session", Agent: agent, Effective: audit.Evidence(g.Rules("session"))}
	if g.AWS != nil {
		info.Account, info.Region = g.AWS.Account[8:], g.AWS.Region
	}
	j, err := audit.OpenSession(home, cwd, info)
	if err != nil {
		return err
	}
	pruneReviews(home)
	q := connect(&clients{ctx: ctx, home: home}, cwd, agent, load, j)
	done := make(chan struct{})
	go func() { defer close(done); q.watch(ctx) }()
	defer func() {
		cancel()
		<-done
		for _, entry := range q.pending() {
			q.finish(entry, "cancelled", "")
		}
		if err := j.Close(resultErr != nil); err != nil {
			resultErr = err
		}
	}()
	fmt.Fprint(os.Stderr, Banner(g))
	return runMediated(ctx, cancel, home, cwd, agent, forward, q.handle, log, j)
}

// connect ties live access, clients and the change queue to one journal.
func connect(c *clients, cwd, agent string, load func() access.Grants, j *audit.Journal) *changeQueue {
	q := newQueue(j, c.home, cwd, agent)
	q.allowed = func(p changes.Plan) bool { return permits(load(), p) }
	q.handle = (binding{ctx: c.ctx, load: load, clients: c, queue: q}).handle
	return q
}

// permits checks a pending plan against current switches. An approved plan
// is not checked again, because stopping halfway could leave it partial.
func permits(g access.Grants, p changes.Plan) bool {
	_, proposals := g.Rules("session").Lookup("changes.propose")
	return proposals && g.ChangeECS == p.ECS.Cluster
}

// Banner summarizes access at launch for the operator.
func Banner(g access.Grants) string {
	text := "no access"
	if s := g.AWS; s != nil {
		text = fmt.Sprintf("AWS …%s %s", s.Account[8:], s.Region)
	}
	if g.ChangeECS != "" {
		text += " · change proposals"
	}
	return "Permit · " + text + "\nChange access any time with permit access in another terminal.\n"
}

func runMediated(ctx context.Context, cancel context.CancelFunc, home, cwd, agent string, forward []string, handle requestHandler, log io.Writer, j *audit.Journal) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	path, err := os.MkdirTemp("/private/tmp", "permit-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(path)
	dir, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = session.LinkClients(path, exe); err != nil {
		return err
	}
	cmd, err := session.Build(agent, forward, path, home, cwd)
	if err != nil {
		return err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	// Let the foreground agent handle Ctrl-C without losing its broker.
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)
	defer signal.Stop(interrupts)
	done := make(chan struct{})
	go func() { defer close(done); handle.serve(ctx, dir, log, j) }()
	err = cmd.Run()
	cancel()
	<-done
	return err
}
