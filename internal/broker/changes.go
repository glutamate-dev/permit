package broker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/aws/mask"
	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/request"
	"github.com/glutamate-dev/permit/internal/store"
)

// askCommands parses the entire set before doing any lookups. Each "--"
// starts another argv, never a shell program or a path for the helper to open.
func (h Host) askCommands(ctx context.Context, set store.Settings, r *request.Request, rest []string) error {
	r.Kind = request.ChangeSet
	for {
		next := slices.Index(rest, "--")
		if next < 0 {
			next = len(rest)
		}
		if next < 2 {
			return policy.UsageError(askUsage)
		}
		if len(r.Steps) >= request.MaxSteps {
			return policy.UsageError(fmt.Sprintf("Split this request into at most %d steps at a time", request.MaxSteps))
		}
		step, profile, area, err := parseStep(set, rest[:next])
		if err != nil {
			return stepError(len(r.Steps)+1, err)
		}
		if r.Target == nil {
			r.Target, r.Profile, r.Region = &profile, profile.Name, area
		} else if r.Profile != profile.Name || r.Region != area {
			return policy.UsageError("Use the same profile and region for every step. Ask separately for other accounts or regions")
		}
		if (len(r.Steps) != 0 || next < len(rest)) && !step.Operation().Class.Changes() {
			return policy.UsageError("Ask separately for a read of stored content. A change set holds only changes")
		}
		if step.UsesPrevious() && (len(r.Steps) == 0 || r.Steps[len(r.Steps)-1].Edit == nil) {
			return policy.UsageError("Use --task-definition @previous only immediately after an edit-task step")
		}
		r.Steps = append(r.Steps, step)
		if next == len(rest) {
			break
		}
		rest = rest[next+1:]
	}
	if err := h.prepareSteps(ctx, r); err != nil {
		return err
	}
	// Keep the simple one-command request and its original AWS result.
	if len(r.Steps) == 1 && r.Steps[0].Preview == nil {
		r.Kind, r.Args, r.Steps = request.Command, r.Steps[0].Args, nil
	}
	return nil
}

func parseStep(set store.Settings, args []string) (request.Step, aws.Profile, string, error) {
	var s request.Step
	var p aws.Profile
	var name, profile, area string
	var err error
	switch args[0] {
	case "aws":
		c, wrong := aws.Check(args[1:])
		name, profile, area, s.Args, err = c.Name, c.Profile, c.Region, c.Args, wrong
		if name == "" {
			return s, p, "", err
		}
		if err == nil && c.Class.Changes() && strings.Contains(strings.Join(c.Args, " "), mask.Text) {
			return s, p, "", policy.UsageError("Do not write a masked placeholder to AWS. For an ECS task definition use edit-task")
		}
	case "edit-task":
		s.Edit, profile, area, err = parseEdit(args[1:])
		name = "ecs register-task-definition"
	default:
		return s, p, "", policy.UsageError(askUsage)
	}
	switch verdict, refusal := set.Decide(name); verdict {
	case aws.Run:
		return s, p, "", policy.UsageError("aws " + name + " needs no approval. Run it directly")
	case aws.Never:
		return s, p, "", refusal
	}
	if err != nil {
		return s, p, "", err
	}
	p, err = set.Connected(profile)
	return s, p, region(area, p), err
}

func parseEdit(args []string) (*request.TaskEdit, string, string, error) {
	opts, words, rest, err := options(args, "--container", "--image", "--env", "--profile", "--region")
	if err != nil {
		return nil, "", "", err
	}
	usage := policy.UsageError(askUsage)
	if len(words) != 1 || rest != nil || len(opts["--image"])+len(opts["--env"]) != 1 {
		return nil, "", "", usage
	}
	for _, values := range opts {
		if len(values) != 1 {
			return nil, "", "", usage
		}
	}
	one := func(key string) string { return strings.Join(opts[key], "") }
	e := &request.TaskEdit{Source: words[0], Container: one("--container"), Value: one("--image")}
	if v, ok := opts["--env"]; ok {
		var hasValue bool
		if e.Variable, e.Value, hasValue = strings.Cut(v[0], "="); !hasValue || e.Variable == "" {
			return nil, "", "", usage
		}
	}
	profile, area := one("--profile"), one("--region")
	if !e.Valid() || strings.Contains(e.Value, mask.Text) || profile != "" && !commands.ValidProfile(profile) || area != "" && !commands.ValidRegion(area) {
		return nil, "", "", usage
	}
	return e, profile, area, nil
}

func stepError(i int, err error) error {
	prefix := fmt.Sprintf("Step %d. ", i)
	var p *policy.Problem
	if errors.As(err, &p) {
		return &policy.Problem{Code: p.Code, Hint: prefix + p.Hint}
	}
	return fmt.Errorf("%s%w", prefix, err)
}

// Limit the number of simultaneous CLI processes and finish before the IPC
// deadline. No partial set is submitted if a check fails or times out.
func (h Host) prepareSteps(ctx context.Context, r *request.Request) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cli, err := h.cli()
	if err != nil {
		return err
	}
	live := h.inspect(ctx, *r)
	errs := make([]error, len(r.Steps))
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	for n := range r.Steps {
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			s := &r.Steps[n]
			if s.Edit == nil {
				if err := cli.Validate(ctx, r.Region, s.Args); err != nil {
					errs[n] = policy.UsageError(err.Error())
					return
				}
			}
			checked, err := live.prepare(*s)
			s.Preview, errs[n] = checked.preview, err
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return errors.New("Permit could not check every step in time. Try a smaller set")
	}
	return checkErrors(errs)
}

// Show all bad resource names in one pass. IPC carries one problem, so retain
// the step numbers and use the most restrictive refusal if several failed.
func checkErrors(errs []error) error {
	var problems []error
	code := ""
	for n, err := range errs {
		if err == nil {
			continue
		}
		if kind := policy.Code(err); kind == "refused" || kind == "usage" && code == "" {
			code = kind
		}
		problems = append(problems, stepError(n+1, err))
	}
	if len(problems) == 0 {
		return nil
	}
	if len(problems) == 1 {
		return problems[0]
	}
	var lines []string
	size := 0
	for _, err := range problems {
		line := err.Error()
		if p, ok := err.(*policy.Problem); ok {
			line = p.Hint
		}
		if size += len(line) + 1; size > 15<<10 {
			lines = append(lines, "More checks failed. Correct these steps and try again")
			break
		}
		lines = append(lines, line)
	}
	if code != "" {
		return &policy.Problem{Code: code, Hint: strings.Join(lines, "\n")}
	}
	if len(lines) == len(problems) && size <= 15<<10 {
		return errors.Join(problems...)
	}
	return errors.New(strings.Join(lines, "\n"))
}

type inspection struct {
	h             Host
	ctx           context.Context
	profile       aws.Profile
	agent, region string
	revision      string // ARN of a verified edit-task in this run only
}

func (h Host) inspect(ctx context.Context, r request.Request) inspection {
	return inspection{h: h, ctx: ctx, profile: *r.Target, agent: r.Agent, region: r.Region}
}

// client checks today's policy and the exact connection the person reviewed.
// Private lookups must be reads the agent could run without approval.
func (i inspection) client(name string, want aws.Verdict) (awscli.CLI, error) {
	var cli awscli.CLI
	if err := i.ctx.Err(); err != nil {
		return cli, err
	}
	set, err := i.h.Settings()
	if err != nil {
		return cli, err
	}
	if verdict, refusal := set.Decide(name); verdict != want {
		if refusal != nil {
			return cli, refusal
		}
		return cli, errors.New("the permissions changed. Ask again")
	}
	p, err := set.Connected(i.profile.Name)
	if err != nil {
		return cli, err
	}
	if p != i.profile {
		return cli, errors.New("the connected profile changed since the request. Check the account and ask again")
	}
	if want == aws.Run {
		if err := i.h.Record(store.Event{Kind: "read", Agent: i.agent, Profile: p.Name, Command: name}); err != nil {
			return cli, err
		}
	}
	if cli, err = i.h.cli(); err != nil {
		return cli, err
	}
	return cli, cli.Verify(i.ctx, p)
}

// read never hands this raw response to an agent, the review or the history.
func (i inspection) read(args ...string) (map[string]json.RawMessage, error) {
	c, err := aws.Check(args)
	if err != nil {
		return nil, err
	}
	cli, err := i.client(c.Name, aws.Run)
	if err != nil {
		return nil, err
	}
	raw, err := cli.Read(i.ctx, i.profile.Name, i.region, c.Args)
	if err != nil {
		return nil, err
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil || aws.Truncated(obj) {
		return nil, fmt.Errorf("incomplete response from aws %s. Check it with a read", c.Name)
	}
	return obj, nil
}

// prepared lives only for the duration of a check or an execution. A private
// ECS input is reconstructed and checked again immediately before dispatch.
type prepared struct {
	preview  *request.Preview
	task     []byte
	confirm  func([]byte) (bool, error)
	resolved string // expected service state with a newly registered revision
}

func (i inspection) prepare(s request.Step) (prepared, error) {
	if s.Edit != nil {
		return i.editTask(*s.Edit)
	}
	switch s.Operation().Name {
	case "elbv2 delete-target-group":
		return i.deleteGroup(option(s.Args, "--target-group-arn"))
	case "elbv2 modify-rule", "elbv2 modify-listener", "elbv2 delete-rule":
		return i.route(s.Args)
	case "ecs update-service":
		return i.service(s.Args)
	}
	return prepared{}, nil
}

// Args have been canonicalized by aws.Check. A list can be written as one
// JSON value following its flag or inline with "=".
func option(args []string, name string) string {
	for n, arg := range args {
		if value, ok := strings.CutPrefix(arg, name+"="); ok {
			return value
		}
		if arg == name && n+1 < len(args) && !strings.HasPrefix(args[n+1], "--") {
			return args[n+1]
		}
	}
	return ""
}

func fingerprint(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// A route cannot be put back if this set also deleted one of its old
// destinations. Keep the saved snapshot, but do not offer a broken inverse.
// The undo request checks the live resources again in case others changed them.
func reversible(r request.Request) []int {
	deleted := map[string]bool{}
	for _, step := range r.Steps {
		if (step.Status == request.Done || step.Status == request.Unclear) && step.Operation().Name == "elbv2 delete-target-group" {
			deleted[option(step.Args, "--target-group-arn")] = true
		}
	}
	var result []int
	for n, step := range r.Steps {
		if step.Status != request.Done || step.Preview == nil || len(step.Preview.Undo) == 0 {
			continue
		}
		undo := step.Preview.Undo
		missing := false
		for _, flag := range []string{"--actions", "--default-actions"} {
			if raw := option(undo, flag); raw != "" {
				d, ok := forward([]byte(raw))
				missing = !ok
				for arn := range d.Weights {
					missing = missing || deleted[arn]
				}
			}
		}
		if !missing {
			result = append(result, n+1)
		}
	}
	return result
}

func (h Host) undo(ctx context.Context, set store.Settings, agent string, args []string) (json.RawMessage, error) {
	const usage = `usage: permit undo ID [STEP] --reason "why"`
	opts, words, rest, err := options(args, "--reason")
	if err != nil {
		return nil, err
	}
	if rest != nil || len(words) < 1 || len(words) > 2 {
		return nil, policy.UsageError(usage)
	}
	why, err := reason(opts, true)
	if err != nil {
		return nil, err
	}
	old, err := h.Request(words[0])
	if err != nil {
		return nil, err
	}
	if old.Kind != request.ChangeSet || !old.Status.Over() {
		return nil, policy.UsageError("Only confirmed steps have a saved inverse. Check permit wait " + old.ID)
	}
	only := 0
	if len(words) == 2 {
		if only, err = strconv.Atoi(words[1]); err != nil || only < 1 || only > len(old.Steps) {
			return nil, policy.UsageError(usage)
		}
	}
	r := request.Request{Agent: agent, Status: request.Waiting, Reason: why, Kind: request.ChangeSet, Target: old.Target, Profile: old.Profile, Region: old.Region, UndoOf: old.ID}
	var expected []string
	for _, number := range slices.Backward(reversible(old)) {
		if only != 0 && only != number {
			continue
		}
		step := old.Steps[number-1]
		c, err := aws.Check(step.Preview.Undo)
		if err != nil || !slices.Equal(c.Args, step.Preview.Undo) || !c.Class.Changes() {
			return nil, errors.New("invalid saved inverse. Check the resource with a read")
		}
		if verdict, refusal := set.Decide(c.Name); verdict != aws.Ask {
			return nil, refusal
		}
		r.Steps = append(r.Steps, request.Step{Args: c.Args})
		after := step.Preview.After
		if step.UsesPrevious() {
			after = step.Confirmed
		}
		expected = append(expected, after)
	}
	if len(r.Steps) == 0 {
		return nil, policy.UsageError("No confirmed, reversible step here. Check the resource with a read")
	}
	if err := h.prepareSteps(ctx, &r); err != nil {
		return nil, err
	}
	for n, step := range r.Steps {
		if step.Preview == nil || step.Preview.Before != expected[n] {
			return nil, policy.Denied("The resource changed since this ran. Check its current settings and ask for a new change")
		}
	}
	return h.submit(r)
}
