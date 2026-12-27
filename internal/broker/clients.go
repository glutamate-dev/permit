package broker

import (
	"context"
	"os"
	"reflect"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker/internal/kubectl"
	"github.com/glutamate-dev/permit/internal/git"
	"github.com/glutamate-dev/permit/internal/kube"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
)

// clients opens host programs on first use and keeps them while the grant
// behind them stays the same. Only the request loop uses it. A client never
// authorizes anything. Every request is compiled against current grants.
type clients struct {
	ctx       context.Context
	home, cwd string
	aws       map[aws.Scope]AWS
	kube      *kubectl.Session
	git       *GitSession
	exchange  *os.Root // the per-session directory shared with the client
	protected []string // host files the sandbox blocked at launch
}

func (c *clients) awsFor(s aws.Scope) (AWS, error) {
	login := s
	login.Cluster, login.Preset, login.Deny = "", "", ""
	b, ok := c.aws[login]
	if !ok {
		var err error
		if b, err = openAWS(c.ctx, c.home, s); err != nil {
			return AWS{}, err
		}
		if c.aws == nil {
			c.aws = map[aws.Scope]AWS{}
		}
		c.aws[login] = b
	}
	b.Scope = s
	return b, nil
}

func (c *clients) kubeFor(g kube.Grant) (*kubectl.Session, error) {
	if c.kube != nil && reflect.DeepEqual(c.kube.Grant, g) {
		return c.kube, nil
	}
	k, err := kubectl.Open(c.ctx, c.home, c.cwd, g)
	if err != nil {
		return nil, err
	}
	// The sandbox cannot be tightened after launch. Never use credentials
	// that the agent might be able to read directly.
	for _, path := range k.Protected {
		if !slices.ContainsFunc(c.protected, func(dir string) bool { return path == dir || strings.HasPrefix(path, dir+"/") }) {
			return nil, policy.ScopeError("This Kubernetes grant uses files added after the session started. Start a new session to use it")
		}
	}
	c.kube = k
	return k, nil
}

func (c *clients) gitFor(g git.Grant) (*GitSession, error) {
	if c.git != nil && reflect.DeepEqual(c.git.Grant, g) {
		return c.git, nil
	}
	s, err := openGitSession(c.home, c.cwd, g)
	if err != nil {
		return nil, err
	}
	s.exchange = c.exchange
	c.git = s
	return s, nil
}

// Kubeconfigs can reference keys anywhere. Protect those of every saved
// grant because the operator may switch to it during the session.
func grantPaths(ctx context.Context, home, cwd string) []string {
	paths, err := kubectl.DefaultPaths(home)
	if err != nil {
		return nil
	}
	names, _ := settings.GrantNames(home, "kubectl")
	for _, name := range names {
		g, err := settings.LoadKube(home, name)
		if err != nil {
			continue
		}
		if extra, err := kubectl.References(ctx, home, cwd, g); err == nil {
			paths = append(paths, extra...)
		}
	}
	return paths
}
