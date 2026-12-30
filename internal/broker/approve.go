package broker

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/request"
	"github.com/glutamate-dev/permit/internal/store"
)

// Identify shows a person where a profile leads before they connect it.
func (h Host) Identify(ctx context.Context, name, region string) (aws.Profile, error) {
	cli, err := h.cli()
	if err != nil {
		return aws.Profile{}, err
	}
	return cli.Identify(ctx, name, region)
}

// Profiles lists the AWS profiles on this Mac.
func (h Host) Profiles(ctx context.Context) ([]string, error) {
	cli, err := h.cli()
	if err != nil {
		return nil, err
	}
	return cli.Profiles(ctx)
}

func (h Host) Region(ctx context.Context, profile string) string {
	cli, err := h.cli()
	if err != nil {
		return ""
	}
	return cli.Region(ctx, profile)
}

// Connect saves what the person saw.
func (h Host) Connect(p aws.Profile) error {
	return h.Update(func(s *store.Settings) error {
		s.Profiles = append(slices.DeleteFunc(s.Profiles, func(q aws.Profile) bool { return q.Name == p.Name }), p)
		return nil
	})
}

// Decline ends a request. The note goes to the agent.
func (h Host) Decline(id, note string) error {
	r, err := h.Move(id, request.Waiting, func(r *request.Request) {
		r.Status, r.Answer = request.Declined, "The person declined this. Do not ask for the same again. Continue with other work or suggest another way"
		if note != "" {
			r.Answer = "The person declined this and says: " + note
		}
	})
	if err != nil {
		return err
	}
	h.discard(r)
	return h.Record(event("declined", r))
}

// outcome is how an approved request ended.
type outcome struct {
	status request.Status
	answer string
	result json.RawMessage
}

func done(answer string) outcome { return outcome{request.Done, answer, nil} }

func failed(err error, unclear bool) outcome {
	if unclear {
		return outcome{request.Unclear, err.Error() + ". It is unclear whether AWS acted on it. Check with a read before you ask again", nil}
	}
	return outcome{request.Failed, err.Error() + ". Nothing was changed", nil}
}

// Approve carries out one request. Only a person's terminal calls it, with the
// request as it was shown there. identity is what the person saw for Connect.
func (h Host) Approve(ctx context.Context, shown request.Request, identity aws.Profile) (request.Request, error) {
	r, err := h.MoveIf(shown.ID, request.Waiting, func(r *request.Request) error {
		if r.Kind != shown.Kind {
			return errors.New("the request changed since review. Nothing ran")
		}
		if r.Kind == request.ChangeSet || r.Kind == request.Command {
			// Only the choice of step numbers can come from the terminal.
			if !shown.ValidSelection() {
				return errors.New("invalid selection. Review the request again")
			}
			selected := shown.Selected
			shown.Selected = nil
			if !reflect.DeepEqual(*r, shown) {
				return errors.New("the request changed since review. Nothing ran")
			}
			r.Selected = slices.Clone(selected)
			for n := range r.Steps {
				if !r.Includes(n + 1) {
					r.Steps[n].Status = request.Skipped
				}
			}
		}
		r.Status = request.Running
		return nil
	})
	if err != nil {
		return request.Request{}, err
	}
	// The history has to hold the approval before anything happens.
	out := outcome{}
	if err := h.Record(event("approved", r)); err != nil {
		out = failed(err, false)
	} else {
		out = h.carryOut(ctx, &r, identity)
	}
	final, err := h.Move(r.ID, request.Running, func(saved *request.Request) {
		saved.Status, saved.Answer, saved.Result, saved.Changes = out.status, out.answer, out.result, r.Changes
		saved.Steps = r.Steps
	})
	if err != nil {
		return r, err
	}
	return final, h.Record(event(string(out.status), final))
}

func (h Host) carryOut(ctx context.Context, r *request.Request, identity aws.Profile) outcome {
	set := func(change func(*store.Settings) error, answer string) outcome {
		if err := h.Update(change); err != nil {
			return failed(err, false)
		}
		return done(answer)
	}
	switch r.Kind {
	case request.Connect:
		if identity.Name != r.Profile || identity.Region != r.Region {
			return failed(errors.New("the profile was not checked"), false)
		}
		if err := h.Connect(identity); err != nil {
			return failed(err, false)
		}
		return done("The person connected the profile " + r.Profile + ". You can read with it now")
	case request.Disconnect:
		return set(func(s *store.Settings) error {
			s.Profiles = slices.DeleteFunc(s.Profiles, func(p aws.Profile) bool { return p.Name == r.Profile })
			return nil
		}, "The profile "+r.Profile+" is no longer connected")
	case request.Allow, request.Deny:
		answer := "Approved. These commands run without asking from now on"
		if r.Kind == request.Deny {
			answer = "These commands are switched off now"
		}
		return set(func(s *store.Settings) error {
			s.Settings = s.With(r.Kind == request.Allow, r.Names)
			return nil
		}, answer)
	case request.Directory:
		if now, err := look(r.Place.Root, r.Place.Target.Dir); err != nil || !same(now, *r.Place) {
			return failed(errors.New("the OpenTofu directory changed again since this request"), false)
		}
		return set(func(s *store.Settings) error { s.SetPlace(*r.Place); return nil },
			"The person approved this OpenTofu directory. Run permit plan again")
	case request.Command:
		return h.command(ctx, *r)
	case request.ChangeSet:
		return h.runSet(ctx, r)
	case request.Plan:
		return h.apply(ctx, r)
	}
	return failed(errors.New("unknown kind of request"), false)
}

// login returns a connected profile that still leads to the same role.
func (h Host) login(ctx context.Context, name string) (awscli.CLI, aws.Profile, error) {
	set, err := h.Settings()
	if err != nil {
		return awscli.CLI{}, aws.Profile{}, err
	}
	p, err := set.Connected(name)
	if err != nil {
		return awscli.CLI{}, p, err
	}
	cli, err := h.cli()
	if err != nil {
		return cli, p, err
	}
	return cli, p, cli.Verify(ctx, p)
}

func (h Host) command(ctx context.Context, r request.Request) outcome {
	c, err := aws.Check(r.Args)
	if err != nil {
		return failed(err, false)
	}
	set, err := h.Settings()
	if err != nil {
		return failed(err, false)
	}
	if verdict, refusal := set.Decide(c.Name); verdict == aws.Never {
		return failed(refusal, false)
	}
	cli, p, err := h.login(ctx, r.Profile)
	if err != nil {
		return failed(err, false)
	}
	if r.Target != nil && *r.Target != p {
		return failed(errors.New("the connected profile changed since the request. Check the account and ask again"), false)
	}
	data, err := cli.Change(ctx, p.Name, r.Region, c.Args)
	return commandResult(c, data, err)
}

func commandResult(c aws.Command, data []byte, err error) outcome {
	if err != nil {
		var f *awscli.Failure
		return failed(err, !errors.As(err, &f) || f.Unclear)
	}
	out := done("Approved. aws " + c.Name + " succeeded. Check the effect with a read, since AWS may still be working on it")
	if c.Partial(data) {
		out.status = request.Unclear
		out.answer = "AWS reported individual failures for aws " + c.Name + ". Some items may have changed. Check with a read before asking again"
	}
	if out.result, err = c.Masked(data); err != nil {
		out.result = nil
		out.answer += ". Permit could not show the answer"
		if c.Class.Changes() {
			out.status = request.Unclear
			out.answer = "AWS accepted aws " + c.Name + " but Permit could not read the answer. Check with a read. Do not repeat this change"
		}
	}
	return out
}
