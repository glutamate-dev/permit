package broker

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker/internal/kubectl"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
)

// The host binds a single set of grants and clients for the session.
// A request can select an operation, never a new grant or executor.
type binding struct {
	grants access.Grants
	ctx    context.Context
	home   string
	aws    *AWS
	kube   *kubectl.Session
	git    *GitSession
	queue  *changeQueue
}

// A list of effective rules and a proposal both depend on the complete
// binding. A single provider read depends only on its own grant. Status
// remains available after revocation so an agent can learn the outcome.
func (b binding) check(r *access.Request) error {
	all := r == nil || r.Decision.Action == "changes propose" || r.Decision.Action == "changes scope"
	if b.grants.Kubernetes != nil && (all || r.Kube != nil) && (b.kube == nil || !b.kube.Current()) {
		return policy.ScopeError("Kubernetes grant revoked or changed. End this session")
	}
	if b.grants.Git != nil && (b.git == nil || !b.git.current()) {
		return policy.ScopeError("Git grant revoked or changed. End this session")
	}
	if g := b.grants.Database; g != nil {
		current, err := settings.LoadDatabase(g.Kind(), b.home, g.Name)
		if err != nil || !reflect.DeepEqual(*g, current) || b.aws == nil || b.aws.Scope != g.AWS {
			return policy.ScopeError("Database grant revoked or changed. End this session")
		}
	}
	if b.queue != nil && b.grants.AWS != nil && (all || r.AWS != nil) && (b.aws == nil || !b.queue.currentECS(b.aws)) {
		return policy.ScopeError("Saved ECS scope changed. End this session")
	}
	return nil
}

func (b binding) handle(args []string, j *audit.Journal) ([]byte, error) {
	if b.queue != nil && (j == nil || b.queue.j != j) {
		return nil, audit.ErrHistory
	}
	if slices.Equal(args, []string{"rules"}) {
		if err := b.check(nil); err != nil {
			return nil, err
		}
		return json.Marshal(b.grants.Rules("session"))
	}
	if len(args) > 1 && args[0] == "explain" {
		r := b.grants.Preview(args[1:], "session")
		return json.Marshal(access.Explain(r.Guard(b.check(&r))))
	}
	r := b.grants.Compile(args, "session")
	return b.run(r.Guard(b.check(&r)), j)
}

// This is the single protected request lifecycle. The journal must
// accept the decision before dispatch and the outcome before release.
func (b binding) run(r access.Request, j *audit.Journal) ([]byte, error) {
	t, err := j.Begin(r.Decision, r.Requested)
	if err != nil {
		return nil, err
	}
	out := audit.Outcome{Status: "ok"}
	data, err := b.dispatch(r, t, &out)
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

func (b binding) dispatch(r access.Request, t *audit.Trace, out *audit.Outcome) ([]byte, error) {
	switch {
	case r.AWS != nil:
		client := b.aws
		if client == nil {
			opened, err := openAWS(b.ctx, b.home, *b.grants.AWS)
			if err != nil {
				return nil, err
			}
			client = &opened
		}
		return client.readAWS(*r.AWS, t, out)
	case r.Kube != nil:
		return b.readKube(*r.Kube, t, out)
	case r.Query != nil:
		return b.readDatabase(*r.Query, t, out)
	case r.Git != nil:
		return b.runGit(*r.Git, t, out)
	case b.queue != nil:
		return b.runChange(r, t, out)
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
	data, err := b.traced(t).runApproved(r.Command)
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
	if json.Unmarshal(data, &summary) == nil {
		if strings.HasPrefix(r.Operation.Key, "ecs ") {
			out.Services = len(summary.Services)
		}
		out.Partial = summary.Truncated || len(summary.Omitted) > 0 || len(summary.Unknown) > 0
	}
	return data, nil
}
