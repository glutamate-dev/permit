package broker

import (
	"context"

	"github.com/glutamate-dev/permit/internal/aws"
)

// clients opens the host CLI on first use and keeps it while the login
// stays the same. Only the request loop uses it. A client never authorizes
// anything. Every request is compiled against current access.
type clients struct {
	ctx  context.Context
	home string
	aws  map[aws.Scope]AWS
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
