package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/guide"
	"github.com/glutamate-dev/permit/internal/request"
	"github.com/glutamate-dev/permit/internal/store"
)

type receipt struct {
	Number  int             `json:"step"`
	Command string          `json:"command"`
	Status  string          `json:"status"`
	Message string          `json:"message,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
}

// runSet never resumes a run. Persist progress before the next change so even
// an interrupted terminal leaves a record of what may have happened.
func (h Host) runSet(ctx context.Context, r *request.Request) outcome {
	live := h.inspect(ctx, *r)
	var results []receipt
	out := done("")
	completed, skipped := 0, 0
	budget := 4 << 20
	for n := range r.Steps {
		step := &r.Steps[n]
		part := receipt{Number: n + 1, Command: "aws " + step.Operation().Name, Status: "not run"}
		switch {
		case step.Status == request.Skipped:
			skipped++
			part.Status = string(request.Skipped)
		case out.status == request.Done:
			step.Status = request.Running
			_, err := h.Move(r.ID, request.Running, func(saved *request.Request) { saved.Steps = r.Steps })
			e := store.Event{Kind: "step", Agent: r.Agent, Request: r.ID, Profile: r.Profile,
				Command: fmt.Sprintf("%d · %s", n+1, guide.StepLine(*step))}
			var ran outcome
			if err != nil {
				ran = failed(err, false)
			} else if err := h.Record(e); err != nil {
				ran = failed(err, false)
			} else {
				ran = live.run(step, e)
			}
			step.Status = ran.status
			part.Status, part.Message = string(ran.status), ran.answer
			if len(ran.result) <= budget {
				part.Result = ran.result
				budget -= len(ran.result)
			} else {
				part.Message += ". Result too large to include"
			}
			if ran.status == request.Done {
				completed++
			}
			if len(r.Steps) == 1 {
				out = ran
			} else if ran.status != request.Done {
				out.status = ran.status
				out.answer = guide.Stopped(n+1, completed, ran.answer)
			}
			if err == nil {
				e.Kind = "step-" + string(ran.status)
				if err := h.Record(e); err != nil && out.status == request.Done {
					out.status = request.Failed
					out.answer = fmt.Sprintf("Stopped after %d completed. Could not record the result. Check the history before continuing", completed)
				}
			}
		}
		results = append(results, part)
	}
	if len(r.Steps) > 1 {
		if out.status == request.Done {
			out.answer = guide.Completed(completed, skipped)
		}
		out.result, _ = json.Marshal(map[string]any{"steps": results})
	}
	out.answer += guide.Undo(r.ID, reversible(*r))
	return out
}

func (i *inspection) run(step *request.Step, e store.Event) outcome {
	name := step.Operation().Name
	args := step.Args
	if step.UsesPrevious() {
		if i.revision == "" {
			return failed(errors.New("the previous step has no verified revision. Check the task definition"), false)
		}
		args = slices.Clone(args)
		args[slices.Index(args, "--task-definition=@previous")] = "--task-definition=" + i.revision
	}
	var c aws.Command
	if step.Edit == nil {
		var err error
		c, err = aws.Check(args)
		if err != nil || c.Name != name || !slices.Equal(c.Args, args) {
			return failed(errors.New("the reviewed command could not be checked. Ask again"), false)
		}
	}
	for attempt := 0; ; attempt++ {
		check, err := i.prepare(*step)
		if err != nil {
			return failed(err, false)
		}
		if !reflect.DeepEqual(step.Preview, check.preview) {
			return failed(errors.New("the live state changed since review. Check it with a read and ask again"), false)
		}
		cli, err := i.client(name, aws.Ask)
		if err != nil {
			return failed(err, false)
		}
		var data []byte
		if step.Edit != nil {
			data, err = cli.RegisterTask(i.ctx, i.profile.Name, i.region, check.task)
		} else {
			data, err = cli.Change(i.ctx, i.profile.Name, i.region, c.Args)
		}
		if err != nil {
			var f *awscli.Failure
			if !errors.As(err, &f) || f.Unclear {
				return failed(err, true)
			}
			// A recently detached group can still be in use. This exact
			// service rejection proves no delete occurred. Never infer that
			// from a timeout, free text, or a failed confirmation.
			if name != "elbv2 delete-target-group" || f.Operation != "DeleteTargetGroup" || f.Code != "ResourceInUse" || attempt >= 4 {
				return failed(err, false)
			}
			if !pause(i.ctx, attempt) {
				return failed(err, false)
			}
			e.Kind = "retry"
			if err := i.h.Record(e); err != nil {
				return failed(err, false)
			}
			continue
		}
		if check.confirm == nil {
			return commandResult(c, data, nil)
		}
		for poll := 0; ; poll++ {
			confirmed, err := check.confirm(data)
			if err != nil || !confirmed && (poll >= 3 || !pause(i.ctx, poll)) {
				message := "AWS accepted aws " + name + " but Permit could not confirm the result"
				if err != nil {
					message += ". " + err.Error()
				}
				return outcome{request.Unclear, message + ". Check with a read. Do not repeat this change", nil}
			}
			if confirmed {
				break
			}
		}
		out := done("Approved and confirmed with a read. aws " + name)
		if step.Edit != nil {
			i.revision = registeredARN(data)
			out.result, _ = json.Marshal(map[string]string{"taskDefinitionArn": i.revision})
		} else {
			if step.UsesPrevious() {
				step.Confirmed = check.resolved
			}
			out.result, _ = c.Masked(data)
		}
		return out
	}
}

func pause(ctx context.Context, n int) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(time.Second << n):
		return true
	}
}
