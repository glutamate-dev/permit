package broker

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/policy"
)

// The host binds a source of access and a set of clients for the session.
// A request can select an operation, never new access or an executor.
type binding struct {
	ctx     context.Context
	load    func() access.Grants
	clients *clients
	queue   *changeQueue
}

// call is one request with the rules in force when it was decided.
type call struct {
	binding
	access.Request
	grants access.Grants
	rules  policy.Snapshot
}

func (b binding) handle(args []string, j *audit.Journal) ([]byte, error) {
	if b.queue != nil && (j == nil || b.queue.j != j) {
		return nil, audit.ErrHistory
	}
	// Resolve the operator's switches for every request. Work that was
	// already authorized may finish.
	g := b.load()
	g.ChangeStatus = b.queue != nil && b.queue.used()
	rules := g.Rules("session")
	if slices.Equal(args, []string{"rules"}) {
		return json.Marshal(rules)
	}
	if len(args) > 1 && args[0] == "explain" {
		return json.Marshal(access.Explain(g.Compile(args[1:], "session")))
	}
	if _, err := j.Authorize(rules); err != nil {
		return nil, err
	}
	return call{binding: b, Request: g.Compile(args, "session"), grants: g, rules: rules}.run(j)
}

// This is the single protected request lifecycle. The journal must
// accept the decision before dispatch and the outcome before release.
func (c call) run(j *audit.Journal) ([]byte, error) {
	t, err := j.Begin(c.Decision, c.Requested)
	if err != nil {
		return nil, err
	}
	out := audit.Outcome{Status: "ok"}
	data, err := c.dispatch(t, &out)
	if err != nil {
		out = audit.Outcome{Status: audit.Result(err)}
	}
	if writeErr := t.Finish(out); writeErr != nil {
		return nil, writeErr
	}
	if err != nil {
		return nil, err
	}
	return data, nil
}

func (c call) dispatch(t *audit.Trace, out *audit.Outcome) ([]byte, error) {
	switch {
	case c.AWS != nil:
		client, err := c.clients.awsFor(*c.grants.AWS)
		if err != nil {
			return nil, err
		}
		return client.readAWS(*c.AWS, t, out)
	case c.queue != nil:
		return c.runChange(t, out)
	}
	return nil, policy.ErrDenied
}

// Only broker-built service and operation names reach the call log. All
// subsequent arguments, including generated tokens, stay with the client.
func (b AWS) traced(t *audit.Trace) AWS {
	next := b.call
	b.call = func(args ...string) ([]byte, error) {
		var data []byte
		var targets []policy.Resource
		// Record derived batch targets even if a later service call fails.
		// STS is a mandatory host check, independent of the public STS rule.
		if t.Action == aws.SummaryKey && args[0] != "sts" {
			read, decision := b.Scope.Compile(args, "session")
			if err := decision.ErrorValue(); err != nil {
				return nil, err
			}
			targets = read.Requested
		}
		err := t.Call(args[0]+" "+args[1], func() error {
			var err error
			data, err = next(args...)
			return err
		}, targets...)
		if err != nil {
			return nil, err
		}
		return data, nil
	}
	return b
}

func (b AWS) readAWS(r aws.Read, t *audit.Trace, out *audit.Outcome) ([]byte, error) {
	run := func(b AWS) ([]byte, error) { return b.runApproved(r.Command) }
	if r.Wide {
		run = func(b AWS) ([]byte, error) { return b.maskedRead(r) }
	}
	data, err := run(b.traced(t))
	if err != nil {
		return nil, err
	}
	out.Returned = b.Scope.Returned(r.Operation, data)
	var summary struct {
		Services  []json.RawMessage
		Unknown   []json.RawMessage
		Truncated bool     `json:"_permitTruncated"`
		Omitted   []string `json:"_permitOmitted"`
	}
	if r.Wide {
		var page struct {
			Truncated bool `json:"_permitTruncated"`
		}
		out.Partial = json.Unmarshal(data, &page) == nil && page.Truncated
		return data, nil
	}
	if json.Unmarshal(data, &summary) == nil {
		if strings.HasPrefix(r.Operation.Key, "ecs ") {
			out.Services = len(summary.Services)
		}
		out.Partial = summary.Truncated || len(summary.Omitted) > 0 || len(summary.Unknown) > 0
	}
	return data, nil
}
