package broker

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker/internal/kubectl"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/session"
)

func RunSession(home, cwd, agent string, forward []string, s aws.Scope, log io.Writer, grant *database.Grant) (resultErr error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b, err := openAWS(ctx, home, s)
	if err != nil {
		return err
	}
	var j *audit.Journal
	if grant == nil {
		j, err = audit.Start(home, cwd, agent, s)
	} else {
		j, err = audit.OpenSession(home, cwd, audit.SessionInfo{Provider: string(grant.Kind()), Agent: agent, Account: s.Account[8:], Region: s.Region, Effective: audit.Evidence(grant.Rules("session"))})
	}
	if err != nil {
		return err
	}
	defer func() {
		if err := j.Close(resultErr != nil); err != nil {
			resultErr = err
		}
	}()
	// Agents can work without AWS. The broker verifies STS on every live
	// read, so a host login can restore access during the same session.
	if agent == "sh" {
		if _, err = b.verifyIdentity(); err != nil {
			return err
		}
	}
	mode := session.Options{Cluster: s.Cluster, Preset: s.PresetName(), Deny: s.Deny}
	handle := requestHandler(b.Tracked)
	if grant != nil {
		mode.Database = grant.Kind()
		handle = databaseHandler(*grant, ctx, home, b)
		mode.Banner = fmt.Sprintf("Permit · %s only · %s/%s · permit %s scope lists approved columns\n", mode.Database, grant.TargetName(), grant.Database, mode.Database)
	} else if agent == "sh" {
		mode.Banner = fmt.Sprintf("Permit · AWS reads · …%s · %s · ECS %s · %s · %s\n", s.Account[8:], s.Region, aws.ClusterLabel(s.Cluster), s.PinLabel(), s.Summary())
		mode.Banner += "Use aws help for the catalog. Only broker requests are mediated. Exit to close the session.\n"
	}
	return runMediated(ctx, cancel, home, cwd, agent, forward, mode, handle, log, j)
}

func runMediated(ctx context.Context, cancel context.CancelFunc, home, cwd, agent string, forward []string, mode session.Options, handle requestHandler, log io.Writer, j *audit.Journal) error {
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
	if mode.Git != nil {
		mode.Git.Attach(dir)
	}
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

func kubeAccess(k *kubectl.Session) *session.KubeAccess {
	if k == nil {
		return nil
	}
	return &session.KubeAccess{Protected: k.Protected}
}
func gitAccess(s *GitSession) *session.GitAccess {
	return &session.GitAccess{Protected: s.Protected, Remote: s.Grant.Remote, Attach: func(root *os.Root) { s.exchange = root }}
}
