// Package broker holds everything that uses a person's AWS login. The helper
// runs reads and plans for agents. Host carries out what a person approved.
package broker

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/aws/mask"
	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/broker/internal/tofucli"
	"github.com/glutamate-dev/permit/internal/guide"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/request"
	"github.com/glutamate-dev/permit/internal/store"
)

// Host has access to the person's logins and to Permit's private files.
type Host struct {
	store.Store

	// Tests replace these.
	cli    func() (awscli.CLI, error)
	tofu   func(context.Context) (tofucli.Tool, error)
	notify func()

	plans *atomic.Int32 // in progress
}

// Busy reports whether a plan is being made.
func (h Host) Busy() bool { return h.plans.Load() > 0 }

func NewHost(home string) Host {
	return Host{
		Store:  store.Store{Home: home},
		cli:    func() (awscli.CLI, error) { return awscli.Find(home) },
		tofu:   func(ctx context.Context) (tofucli.Tool, error) { return tofucli.Find(ctx, home) },
		notify: notify,
		plans:  new(atomic.Int32),
	}
}

// notify shows fixed text only. An agent could otherwise write its own.
func notify() {
	cmd := exec.Command("/usr/bin/osascript", "-e", `display notification "An agent is waiting for your approval. Run permit in a terminal." with title "Permit"`)
	if cmd.Start() == nil {
		go cmd.Wait()
	}
}

// Text is the answer to everything but aws and wait.
type Text struct {
	Text string `json:"text"`
	// Request continues in wait.
	Request string `json:"request,omitempty"`
}

func text(s, id string) (json.RawMessage, error) { return json.Marshal(Text{s, id}) }

// Serve answers agents until the context ends.
func (h Host) Serve(ctx context.Context, dir string) error {
	started := time.Now()
	if err := errors.Join(h.Create(), h.Tidy(started)); err != nil {
		return err
	}
	go func() {
		for tick := time.NewTicker(time.Hour); ; {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				h.Tidy(started)
			}
		}
	}()
	return ipc.Serve(ctx, dir, h.Handle)
}

// Handle treats every request as one from an agent, whoever sent it.
func (h Host) Handle(ctx context.Context, r ipc.Request) (json.RawMessage, error) {
	if len(r.Args) == 0 {
		return nil, policy.UsageError("Run permit guide")
	}
	r.Agent = agentName(r.Agent)
	set, err := h.Settings()
	if err != nil {
		return nil, err
	}
	switch args := r.Args[1:]; r.Args[0] {
	case "aws":
		return h.read(ctx, set, r.Agent, args)
	case "guide":
		waiting, err := h.Waiting()
		if err != nil {
			return nil, err
		}
		var others []string
		if cli, err := h.cli(); err == nil {
			others, _ = cli.Profiles(ctx)
		}
		return text(guide.Full(set.Settings, others, waiting), "")
	case "ask":
		return h.ask(ctx, set, r.Agent, args)
	case "list":
		if len(args) != 0 {
			return nil, policy.UsageError("usage: permit list")
		}
		pending, err := h.Pending()
		if err != nil {
			return nil, err
		}
		return text(guide.Pending(pending), "")
	case "withdraw":
		if len(args) != 1 {
			return nil, policy.UsageError("usage: permit withdraw ID")
		}
		// The exchange is shared. An agent's claimed name is not an identity.
		saved, err := h.MoveIf(args[0], request.Waiting, func(found *request.Request) error {
			e := event("withdrawn", *found)
			e.Agent = r.Agent
			found.Status = request.Withdrawn
			return h.Record(e)
		})
		if err != nil {
			return nil, err
		}
		h.discard(saved)
		return text(saved.View(time.Now()).Text, "")
	case "undo":
		return h.undo(ctx, set, r.Agent, args)
	case "plan":
		return h.plan(ctx, set, r, args)
	case "status":
		if len(args) != 1 {
			return nil, policy.UsageError("usage: permit wait ID")
		}
		found, err := h.Request(args[0])
		if err != nil {
			return nil, err
		}
		return json.Marshal(found.View(time.Now()))
	}
	return nil, policy.UsageError("Unknown request. Run permit guide")
}

// Agents name themselves, so only known names enter the history.
func agentName(name string) string {
	if slices.Contains([]string{"claude", "codex", "you"}, name) {
		return name
	}
	return "agent"
}

func (h Host) read(ctx context.Context, set store.Settings, agent string, args []string) (json.RawMessage, error) {
	c, wrong := aws.Check(args)
	if c.Name == "" {
		return nil, wrong
	}
	// What the command does matters more than a mistake in its options.
	if verdict, refusal := set.Decide(c.Name); verdict != aws.Run {
		if err := h.Record(store.Event{Kind: "refused", Agent: agent, Command: c.Name}); err != nil {
			return nil, err
		}
		return nil, refusal
	}
	if wrong != nil {
		return nil, wrong
	}
	p, err := set.Connected(c.Profile)
	if err != nil {
		return nil, err
	}
	cli, err := h.cli()
	if err != nil {
		return nil, err
	}
	e := store.Event{Kind: "read", Agent: agent, Profile: p.Name, Command: c.Name}
	if err := h.Record(e); err != nil {
		return nil, err
	}
	data, err := func() ([]byte, error) {
		if err := cli.Verify(ctx, p); err != nil {
			return nil, err
		}
		if c.Name == aws.Identity {
			return json.Marshal(map[string]string{"Account": p.Account, "Role": p.Role})
		}
		data, err := cli.Read(ctx, p.Name, region(c.Region, p), c.Args)
		if err != nil {
			return nil, err
		}
		return c.Masked(data)
	}()
	if err != nil {
		e.Kind = "failed"
		return nil, errors.Join(err, h.Record(e))
	}
	return data, nil
}

func region(asked string, p aws.Profile) string {
	if asked != "" {
		return asked
	}
	return p.Region
}

const askUsage = `usage: permit ask --reason "why" -- aws SERVICE OPERATION ... [-- aws ...]
       permit ask --reason "why" -- edit-task FAMILY:REV --container NAME (--image IMAGE | --env NAME=VALUE)
       permit ask connect|disconnect PROFILE
       permit ask allow|deny "SERVICE OPERATION" ...`

// options splits "--name value" pairs from the words before "--".
func options(args []string, names ...string) (values map[string][]string, words, rest []string, err error) {
	values = map[string][]string{}
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			return values, words, args[i+1:], nil
		}
		name, value, inline := strings.Cut(args[i], "=")
		if !strings.HasPrefix(name, "--") {
			if args[i] == "aws" && len(words) == 0 {
				return values, words, args[i:], nil
			}
			words = append(words, args[i])
			continue
		}
		if !slices.Contains(names, name) {
			return nil, nil, nil, policy.UsageError("Unknown option " + name)
		}
		if !inline {
			if i++; i == len(args) {
				return nil, nil, nil, policy.UsageError("Missing value for " + name)
			}
			value = args[i]
		}
		values[name] = append(values[name], value)
	}
	return values, words, nil, nil
}

// reason is shown to the person next to what they approve.
func reason(values map[string][]string, required bool) (string, error) {
	given := strings.TrimSpace(strings.Join(values["--reason"], " "))
	if given == "" && required {
		return "", policy.UsageError("Add --reason \"why\" for the person who decides")
	}
	if len(given) > 500 || strings.ContainsFunc(given, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", policy.UsageError("Keep --reason to one line of up to 500 characters")
	}
	return mask.String(given), nil
}

func (h Host) ask(ctx context.Context, set store.Settings, agent string, args []string) (json.RawMessage, error) {
	values, words, rest, err := options(args, "--reason", "--region")
	if err != nil {
		return nil, err
	}
	r := request.Request{Agent: agent, Status: request.Waiting}
	if r.Reason, err = reason(values, rest != nil); err != nil {
		return nil, err
	}
	usage := policy.UsageError(askUsage)
	switch {
	case rest != nil && len(words) == 0 && len(rest) > 1:
		if len(values["--region"]) > 0 {
			return nil, policy.UsageError("Put --region after the AWS command or edit-task")
		}
		err = h.askCommands(ctx, set, &r, rest)
	case rest != nil || len(words) < 2:
		err = usage
	default:
		r.Kind, r.Names = request.Kind(words[0]), words[1:]
		switch r.Kind {
		case request.Connect, request.Disconnect:
			if r.Profile, r.Names = words[1], nil; len(words) != 2 {
				return nil, usage
			}
			err = h.askProfile(ctx, set, &r, values["--region"])
		case request.Allow, request.Deny:
			check := aws.CanAllow
			if r.Kind == request.Deny {
				check = aws.CanDeny
			}
			for _, name := range r.Names {
				err = errors.Join(err, check(name))
			}
		default:
			err = usage
		}
	}
	if err != nil {
		return nil, err
	}
	return h.submit(r)
}

func (h Host) submit(r request.Request) (json.RawMessage, error) {
	added := false
	r, err := h.Submit(r, func(newRequest request.Request) error {
		added = true
		return h.Record(event("asked", newRequest))
	})
	if err != nil {
		return nil, err
	}
	if added {
		h.notify()
	}
	return text(r.View(time.Now()).Text, r.ID)
}

func (h Host) askProfile(ctx context.Context, set store.Settings, r *request.Request, regions []string) error {
	_, err := set.Connected(r.Profile)
	if r.Kind == request.Disconnect {
		return err
	}
	cli, err := h.cli()
	if err != nil {
		return err
	}
	names, err := cli.Profiles(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(names, r.Profile) {
		return policy.UsageError("There is no AWS profile " + r.Profile + " on this Mac. Available: " + strings.Join(names, ", "))
	}
	if r.Region = cli.Region(ctx, r.Profile); len(regions) > 0 {
		r.Region = regions[0]
	}
	if !commands.ValidRegion(r.Region) {
		return policy.UsageError("The profile " + r.Profile + " sets no region. Add --region, such as --region eu-central-1")
	}
	return nil
}

// event describes a request for the history.
func event(kind string, r request.Request) store.Event {
	return store.Event{Kind: kind, Agent: r.Agent, Profile: r.Profile, Command: guide.Title(r), Request: r.ID, Reason: r.Reason}
}
