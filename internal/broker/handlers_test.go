package broker

import (
	"context"
	"slices"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker/internal/kubectl"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/settings"
)

// These handlers use fake or loopback clients with fixed switches. Saved
// grants are still checked for every request, as LoadAccess does.

func fixedAWS(b *AWS) map[aws.Scope]AWS {
	if b == nil {
		return nil
	}
	login := b.Scope
	login.Cluster, login.Preset, login.Deny = "", "", ""
	return map[aws.Scope]AWS{login: *b}
}

func revoked(g access.Grants, provider string) access.Grants {
	g.Unavailable = map[string]string{provider: "The saved " + provider + " grant was revoked or changed. Ask the operator to check permit access"}
	return g
}

func changeGrants(k *kubectl.Session, b *AWS) access.Grants {
	var g access.Grants
	if k != nil {
		g.Kubernetes, g.ChangeKube = &k.Grant, true
	}
	if b != nil {
		s, err := b.ForChanges(b.Cluster)
		if err != nil {
			panic(err)
		}
		g.AWS, g.ChangeECS = &s, s.Cluster
	}
	return g
}

func newChangeQueue(ctx context.Context, j *audit.Journal, home, cwd, agent string, k *kubectl.Session, b *AWS) *changeQueue {
	q := newQueue(j, home, cwd, agent)
	if err := q.aim(ctx, k, b); err != nil {
		panic(err)
	}
	load := func() access.Grants {
		if k != nil && !k.Current() {
			return revoked(access.Grants{}, "changes")
		}
		if b != nil {
			if s, err := b.ForChanges(b.Cluster); err != nil || !q.currentECS(s) {
				return revoked(access.Grants{}, "changes")
			}
		}
		return changeGrants(k, b)
	}
	c := &clients{ctx: ctx, home: home, cwd: cwd, kube: k, aws: fixedAWS(b)}
	q.handle = (binding{ctx: ctx, load: load, clients: c, queue: q}).handle
	return q
}

func kubeHandler(k *kubectl.Session, ctx context.Context) requestHandler {
	load := func() access.Grants {
		if !k.Current() {
			return revoked(access.Grants{}, "kubectl")
		}
		return access.Grants{Kubernetes: &k.Grant}
	}
	return (binding{ctx: ctx, load: load, clients: &clients{ctx: ctx, home: k.Home, kube: k}}).handle
}

func databaseHandler(g database.Grant, ctx context.Context, home string, b AWS) requestHandler {
	load := func() access.Grants {
		if current, err := settings.LoadDatabase(g.Kind(), home, g.Name); err != nil || !current.Created.Equal(g.Created) {
			return revoked(access.Grants{}, string(g.Kind()))
		}
		return access.Grants{}.WithDatabase(&g)
	}
	return (binding{ctx: ctx, load: load, clients: &clients{ctx: ctx, home: home, aws: fixedAWS(&b)}}).handle
}

func (s *GitSession) handler(ctx context.Context) requestHandler {
	load := func() access.Grants {
		if current, err := settings.LoadGit(s.home, s.Grant.Name); err != nil || !current.Created.Equal(s.Grant.Created) || !slices.Equal(current.Branches, s.Grant.Branches) {
			return revoked(access.Grants{}, "git")
		}
		return access.Grants{Git: &s.Grant}
	}
	return (binding{ctx: ctx, load: load, clients: &clients{ctx: ctx, home: s.home, git: s}}).handle
}
