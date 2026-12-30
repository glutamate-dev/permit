package broker

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/broker/internal/tofucli"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/request"
	"github.com/glutamate-dev/permit/internal/store"
	"github.com/glutamate-dev/permit/internal/tofu"
)

const planUsage = `usage: permit plan [DIRECTORY] --reason "why" [--profile NAME] [--apply-with NAME] [--var-file FILE]`

const planTime = 20 * time.Minute

// plan starts OpenTofu and returns at once. The caller waits for the result.
func (h Host) plan(ctx context.Context, set store.Settings, from ipc.Request, args []string) (json.RawMessage, error) {
	values, words, rest, err := options(args, "--reason", "--profile", "--apply-with", "--var-file")
	if err != nil {
		return nil, err
	}
	single := func(name string) string { return strings.Join(values[name], " ") }
	if rest != nil || len(words) > 1 {
		return nil, policy.UsageError(planUsage)
	}
	r := request.Request{Kind: request.Plan, Agent: from.Agent, Status: request.Planning}
	if r.Reason, err = reason(values, true); err != nil {
		return nil, err
	}
	p, err := set.Connected(single("--profile"))
	if err != nil {
		return nil, err
	}
	r.Profile, r.Region = p.Name, p.Region
	changes := &request.Changes{Variables: values["--var-file"], ApplyWith: single("--apply-with")}
	if changes.ApplyWith != "" {
		other, err := set.Connected(changes.ApplyWith)
		if err != nil {
			return nil, err
		}
		if other.Account != p.Account {
			return nil, policy.UsageError("--apply-with needs a profile of the same account")
		}
	}
	dir := "."
	if len(words) == 1 {
		dir = words[0]
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(from.Dir, dir)
	}
	root, name, err := locate(h.Home, dir)
	if err != nil {
		return nil, err
	}
	if changes.Place, err = look(root, name); err != nil {
		return nil, policy.UsageError(err.Error())
	}
	// An agent can edit the lock file and what tofu init recorded, so a person
	// decides on each difference before OpenTofu runs with their login.
	if approved, ok := set.Place(root, name); !ok || !same(approved, changes.Place) {
		return h.submit(request.Request{Kind: request.Directory, Agent: r.Agent, Reason: r.Reason, Status: request.Waiting, Place: &changes.Place})
	}
	r.Changes = changes
	if r, err = h.Add(r); err != nil {
		return nil, err
	}
	if err := h.Record(event("planned", r)); err != nil {
		return nil, err
	}
	h.plans.Add(1)
	go func() {
		defer h.plans.Add(-1)
		// The caller has its answer already. The plan goes on without it.
		h.finishPlan(context.WithoutCancel(ctx), r)
	}()
	return text(r.View(time.Now()).Text, r.ID)
}

func (h Host) finishPlan(ctx context.Context, r request.Request) {
	ctx, cancel := context.WithTimeout(ctx, planTime)
	defer cancel()
	c := *r.Changes
	err := h.prepare(ctx, r, &c)
	empty := err == nil && c.Plan.Empty()
	if (err != nil || empty) && c.Run != "" {
		os.RemoveAll(filepath.Join(h.Runs(), c.Run))
		c.Run = ""
	}
	saved, moveErr := h.Move(r.ID, request.Planning, func(r *request.Request) {
		switch r.Changes = &c; {
		case err != nil:
			r.Status, r.Answer = request.Failed, err.Error()
		case empty:
			r.Status, r.Answer = request.Done, "OpenTofu would change nothing. The files match AWS"
		default:
			r.Status = request.Waiting
		}
	})
	if moveErr != nil {
		// Most likely too large. Without a review nothing can be applied.
		h.Move(r.ID, request.Planning, func(r *request.Request) {
			r.Status, r.Answer = request.Failed, "Permit could not save this plan: "+moveErr.Error()
		})
		return
	}
	if saved.Status == request.Waiting {
		if h.Record(event("asked", saved)) == nil {
			h.notify()
		}
	} else if saved.Status == request.Failed {
		h.Record(event("failed", saved))
	}
}

func (h Host) prepare(ctx context.Context, r request.Request, c *request.Changes) error {
	tool, err := h.tofu(ctx)
	if err != nil {
		return err
	}
	login, err := h.credentials(ctx, r.Profile)
	if err != nil {
		return err
	}
	w, err := tofucli.Open(h.Runs(), tool, source(*c))
	if err != nil {
		return err
	}
	c.Run, c.Version, w.Tag = w.Name(), tool.Version, "permit/"+r.ID
	defer w.Forget()
	if err := w.Prepare(ctx, login); err != nil {
		return explain(err)
	}
	if c.Files, err = w.Digest(); err != nil {
		return err
	}
	data, err := w.Plan(ctx, login, false, c.Variables...)
	if err != nil {
		return explain(err)
	}
	if c.Plan, err = tofu.Parse(data); err != nil {
		return err
	}
	c.Key = make([]byte, 32)
	rand.Read(c.Key)
	c.Digest = c.Plan.Digest(c.Key)
	return nil
}

// apply plans again first, because AWS or the state may have changed since the
// review.
func (h Host) apply(ctx context.Context, r *request.Request) (out outcome) {
	c := r.Changes
	nothing := func(err error) outcome { return failed(err, false) }
	set, err := h.Settings()
	if err != nil {
		return nothing(err)
	}
	keep := false
	defer func() {
		if !keep {
			h.discard(*r)
			c.Run = ""
		}
	}()
	if approved, ok := set.Place(c.Root, c.Target.Dir); !ok || !same(approved, c.Place) {
		return nothing(errors.New("the approval of this directory changed after the plan. Run permit plan again"))
	}
	profile := r.Profile
	if c.ApplyWith != "" {
		profile = c.ApplyWith
	}
	login, err := h.credentials(ctx, profile)
	if err != nil {
		return nothing(err)
	}
	w, err := tofucli.Reopen(filepath.Join(h.Runs(), c.Run), source(*c))
	if err != nil {
		return nothing(err)
	}
	w.Tag = "permit/" + r.ID
	defer w.Forget()
	if files, err := w.Digest(); err != nil || files != c.Files {
		return nothing(errors.New("the private copy of this plan changed. Run permit plan again"))
	}
	data, err := w.Plan(ctx, login, true, c.Variables...)
	if err != nil {
		return nothing(explain(err))
	}
	again, err := tofu.Parse(data)
	if err != nil {
		return nothing(err)
	}
	if again.Digest(c.Key) != c.Digest {
		return nothing(errors.New("AWS or the state changed since the review, so the plan is out of date. Run permit plan again"))
	}
	if err := w.Apply(ctx, login); err != nil {
		answer := explain(err).Error() + "\nSome changes may be done. Run permit plan to see what is left"
		if path, unsaved := w.Unsaved(); unsaved {
			keep = true
			answer += "\nOpenTofu could not save its state. The person has to restore it with tofu state push from " + path
		}
		return outcome{request.Unclear, answer, nil}
	}
	return done("Approved and applied. " + c.Plan.Summary())
}

// discard removes the private copy of a plan.
func (h Host) discard(r request.Request) {
	if r.Changes != nil && r.Changes.Run != "" {
		os.RemoveAll(filepath.Join(h.Runs(), r.Changes.Run))
	}
}

func source(c request.Changes) tofucli.Source {
	t := c.Target
	return tofucli.Source{Checkout: c.Root, Dir: t.Dir, Lock: t.Lock, Backend: t.Backend, Workspace: t.Workspace}
}

func (h Host) credentials(ctx context.Context, name string) (tofucli.Credentials, error) {
	cli, p, err := h.login(ctx, name)
	if err != nil {
		return tofucli.Credentials{}, err
	}
	l, err := cli.Export(ctx, name)
	return tofucli.Credentials{AccessKeyID: l.AccessKeyId, SecretAccessKey: l.SecretAccessKey, SessionToken: l.SessionToken, Region: p.Region}, err
}

// explain drops OpenTofu's own words. They can contain a secret that an
// agent's configuration asked for.
func explain(err error) error {
	var f *tofucli.Failure
	if !errors.As(err, &f) {
		return err
	}
	text := f.Errors.ForAgent()
	if text == "" {
		text = "no place given"
	}
	if f.Refused {
		text += "\nThe configuration tried to reach a host other than AWS, which Permit blocks"
	}
	return fmt.Errorf("%s\n%s", f.Error(), text)
}

// locate finds the checkout around an OpenTofu directory.
func locate(home, dir string) (root, name string, err error) {
	if dir, err = filepath.EvalSymlinks(dir); err != nil || !filepath.IsAbs(dir) {
		return "", "", policy.UsageError("There is no such directory")
	}
	root = dir
	for at := dir; ; at = filepath.Dir(at) {
		if _, err := os.Lstat(filepath.Join(at, ".git")); err == nil {
			root = at
			break
		}
		if filepath.Dir(at) == at {
			break
		}
	}
	if in, err := filepath.Rel(root, home); err != nil || filepath.IsLocal(in) {
		return "", "", policy.UsageError("Choose a directory below a checkout, not the home directory")
	}
	name, err = filepath.Rel(root, dir)
	return root, name, err
}

func same(a, b request.Place) bool { return reflect.DeepEqual(a, b) }

// look reads what decides which programs run in a directory and where its
// state goes.
func look(root, dir string) (request.Place, error) {
	t := tofu.Target{Dir: dir, Workspace: "default"}
	p := func(err error) (request.Place, error) { return request.Place{Root: root, Target: t}, err }
	from, err := os.OpenRoot(filepath.Join(root, dir))
	if err != nil {
		return p(errors.New("Permit cannot open this directory"))
	}
	defer from.Close()
	read := func(name string) ([]byte, error) {
		f, err := from.Open(name)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		} else if err != nil {
			return nil, fmt.Errorf("Permit cannot read %s", name)
		}
		defer f.Close()
		if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			return nil, fmt.Errorf("Permit cannot read %s", name)
		}
		return io.ReadAll(io.LimitReader(f, 1<<20))
	}
	lock, err := read(tofucli.LockFile)
	if err != nil {
		return p(err)
	}
	if t.Providers, err = tofu.Providers(lock); err != nil {
		return p(err)
	}
	t.Lock = tofucli.Digest(lock)
	recorded, err := read(".terraform/terraform.tfstate")
	if err != nil {
		return p(err)
	}
	if t.Backend, err = tofu.InstalledBackend(recorded, filepath.Join(root, dir)); err != nil {
		return p(err)
	}
	if path, ok := t.Backend.Config["path"].(string); ok && t.Backend.Type == "local" {
		// OpenTofu overwrites this file, so it must not be just any file.
		if rel, err := filepath.Rel(root, path); err != nil || !filepath.IsLocal(rel) || !strings.HasSuffix(path, ".tfstate") {
			return p(errors.New("A local state must be a .tfstate file inside the checkout"))
		}
	}
	name, err := read(".terraform/environment")
	if err != nil {
		return p(err)
	}
	if len(name) > 0 {
		t.Workspace = strings.TrimSpace(string(name))
	}
	return p(t.Valid())
}
