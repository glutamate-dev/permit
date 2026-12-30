package console

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/policy"
)

func (c *Console) reads() []string {
	terms := strings.Fields(strings.ToLower(c.filter))
	if len(terms) == 0 {
		return c.catalog
	}
	var keys []string
	for _, key := range c.catalog {
		if !slices.ContainsFunc(terms, func(term string) bool { return !strings.Contains(key, term) }) {
			keys = append(keys, key)
		}
	}
	return keys
}

// readOptions splits the syntax of a read into its options. Those that the
// caller may leave out keep their brackets.
func readOptions(key string) []string {
	var options []string
	for _, field := range strings.Fields(aws.Syntax(key))[2:] {
		if strings.HasPrefix(strings.TrimPrefix(field, "["), "--") || len(options) == 0 {
			options = append(options, field)
		} else {
			options[len(options)-1] += " " + field
		}
	}
	return options
}

// example starts the command line with what the read needs. It ends at the
// first value that the operator has to fill in.
func (c *Console) example(key string) string {
	line := "aws " + key
	for _, option := range readOptions(key) {
		name, value, _ := strings.Cut(strings.Trim(option, "[]"), " ")
		switch {
		case (name == "--cluster" || name == "--clusters") && c.Scope.Cluster != "*":
			line += " " + name + " " + c.Scope.Cluster
		case strings.HasPrefix(option, "["):
		case value == "":
			line += " " + name
		default:
			return line + " " + name + " "
		}
	}
	return line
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
