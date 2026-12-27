package broker

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/database"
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
	c := &clients{ctx: ctx, home: home, cwd: cwd, protected: grantPaths(ctx, home, cwd)}
	q := connect(c, agent, load, j)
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
	mode := session.Options{Protected: c.protected, Banner: Banner(g, agent)}
	return runMediated(ctx, cancel, home, cwd, agent, forward, mode, c, q.handle, log, j)
}

// connect ties live access, clients and the change queue to one journal.
func connect(c *clients, agent string, load func() access.Grants, j *audit.Journal) *changeQueue {
	q := newQueue(j, c.home, c.cwd, agent)
	q.allowed = func(p changes.Plan) bool { return permits(load(), p) }
	q.handle = (binding{ctx: c.ctx, load: load, clients: c, queue: q}).handle
	return q
}

// permits checks a pending plan against current switches. An approved plan
// is not checked again, because stopping halfway could leave it partial.
func permits(g access.Grants, p changes.Plan) bool {
	for _, step := range p.Steps {
		switch step.Spec.Platform {
		case "kube":
			if !g.ChangeKube || p.Kube == nil || g.Kubernetes.Name != p.Kube.Grant || !g.Kubernetes.Created.Equal(p.Kube.Created) {
				return false
			}
		case "ecs":
			if p.ECS == nil || g.ChangeECS != p.ECS.Cluster {
				return false
			}
		}
	}
	_, proposals := g.Rules("session").Lookup("changes.propose")
	return proposals
}

// Banner summarizes access at launch for the operator.
func Banner(g access.Grants, agent string) string {
	var on []string
	if s := g.AWS; s != nil {
		on = append(on, fmt.Sprintf("AWS …%s %s", s.Account[8:], s.Region))
	}
	if k := g.Kubernetes; k != nil {
		label := "Kubernetes " + k.Namespace
		if k.Logs && !slices.Contains(g.Off, "kube.logs") {
			label += " with logs"
		}
		on = append(on, label)
	}
	for _, d := range []*database.Grant{g.MySQL, g.Redshift} {
		if d != nil {
			on = append(on, string(d.Kind())+" "+d.Database)
		}
	}
	if g.Git != nil {
		on = append(on, "Git "+strings.Join(g.Git.Branches, " "))
	}
	if g.ChangeKube || g.ChangeECS != "" {
		on = append(on, "change proposals")
	}
	if len(on) == 0 {
		on = []string{"no access"}
	}
	text := "Permit · " + strings.Join(on, " · ") + "\nChange access any time with permit access in another terminal.\n"
	if risk := CombinedRisk(g, agent); risk != "" {
		text += "Warning · " + risk + "\n"
	}
	return text
}

// CombinedRisk describes a path from sensitive data to the outside. An
// unknown agent only considers what the switches themselves allow.
func CombinedRisk(g access.Grants, agent string) string {
	sensitive := g.MySQL != nil || g.Redshift != nil || g.Kubernetes != nil && g.Kubernetes.Logs && !slices.Contains(g.Off, "kube.logs")
	switch {
	case sensitive && g.Git != nil && !slices.Contains(g.Off, "git.push"):
		return "The agent can read logs or database rows and push code in the same session."
	case sensitive && agent == "claude":
		return "Claude Code keeps network access while it can read logs or database rows."
	}
	return ""
}

func runMediated(ctx context.Context, cancel context.CancelFunc, home, cwd, agent string, forward []string, mode session.Options, c *clients, handle requestHandler, log io.Writer, j *audit.Journal) error {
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
	c.exchange = dir
	if err = mode.LinkClients(path, exe); err != nil {
		return err
	}
	cmd, err := session.Build(agent, forward, path, home, cwd, mode)
	if err != nil {
		return err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	fmt.Fprint(os.Stderr, mode.Banner)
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
