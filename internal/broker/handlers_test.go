package broker

import (
	"context"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
)

// These handlers use fake or loopback clients with fixed switches. The
// saved scope is still checked for every request, as LoadAccess does.

func fixedAWS(b *AWS) map[aws.Scope]AWS {
	login := b.Scope
	login.Cluster, login.Preset, login.Deny = "", "", ""
	return map[aws.Scope]AWS{login: *b}
}

func changeGrants(b *AWS) access.Grants {
	s, err := b.ForChanges(b.Cluster)
	if err != nil {
		panic(err)
	}
	return access.Grants{AWS: &s, ChangeECS: s.Cluster}
}

func newChangeQueue(ctx context.Context, j *audit.Journal, home, cwd, agent string, b *AWS) *changeQueue {
	q := newQueue(j, home, cwd, agent)
	if err := q.aim(ctx, *b); err != nil {
		panic(err)
	}
	load := func() access.Grants {
		g := changeGrants(b)
		if !q.currentECS(*g.AWS) {
			return access.Grants{Unavailable: map[string]string{"changes": "The saved scope changed. Ask the operator to check permit access"}}
		}
		return g
	}
	q.handle = (binding{ctx: ctx, load: load, clients: &clients{ctx: ctx, home: home, aws: fixedAWS(b)}, queue: q}).handle
	return q
}
