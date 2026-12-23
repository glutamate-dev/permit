package console

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/policy"
)

func (c *Console) reads() []string {
	var keys []string
	terms := strings.Fields(strings.ToLower(c.filter))
next:
	for key := range c.catalog {
		for _, term := range terms {
			if !strings.Contains(key, term) {
				continue next
			}
		}
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func (c *Console) example(key string) string {
	op := c.catalog[key]
	parts := []string{"aws", key}
	for _, option := range op.Options {
		spec := option.Name
		if option.Optional && spec != "cluster" {
			continue
		}
		value := ""
		if spec == "cluster" || spec == "clusters" {
			value = c.Scope.Cluster
			if value == "*" {
				value = "default"
			}
		}
		parts = append(parts, "--"+spec, value)
		if value == "" {
			break
		}
	}
	return strings.Join(parts, " ")
}

func (c *Console) read(line string) {
	args := strings.Fields(line)
	if len(args) > 0 && args[0] == "aws" {
		args = args[1:]
	}
	if c.journal == nil {
		j, err := audit.Start(c.home, c.cwd, "console", c.Scope)
		if err != nil {
			c.notice = err.Error()
			return
		}
		c.journal = j
	}
	d, run := broker.PrepareRead(c.home, c.Scope, args, c.journal)
	if err := d.ErrorValue(); err != nil {
		if _, writeErr := run(context.Background()); errors.Is(writeErr, audit.ErrHistory) {
			c.notice = writeErr.Error()
			return
		}
		c.notice = strings.TrimPrefix(err.Error(), "Permit ")
		if policy.Code(err) == "usage" {
			c.record("invalid", d.Action)
		} else {
			c.notice = "Denied · " + strings.TrimPrefix(c.notice, "denied ")
			c.record("denied", d.Action)
		}
		return
	}
	c.title = d.Action
	c.mode = ""
	c.busy = "Reading " + c.title
	c.work = func(ctx context.Context) completion {
		data, err := run(ctx)
		return completion{data: data, err: err}
	}
}
