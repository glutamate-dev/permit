package broker

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/broker/internal/tofucli"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/tofu"
)

// Tofu plans and applies OpenTofu changes from an ordinary shell.
type Tofu struct {
	Home, Cwd, Caller string

	// Tests replace the login and the installed program.
	login func(context.Context, aws.Scope) (tofucli.Credentials, error)
	find  func(context.Context) (tofucli.Tool, error)
}

type PlanRequest struct {
	Dir, Reason string
	Variables   []string
}

// TargetReview is what a person approves once for each directory.
type TargetReview struct {
	Current tofu.Target
	Saved   *tofu.Target
}

var (
	errTarget = policy.Denied("This OpenTofu directory is new, or its providers or state location changed. Ask the operator to run permit plan there and approve it")
	errPerson = policy.Denied("Only a person at a terminal can apply a plan. Ask the operator to run permit apply")
)

// Plan returns a plan that waits for a person. The result has no ID when
// nothing would change.
func (h Tofu) Plan(ctx context.Context, r PlanRequest, approve func(TargetReview) error) (settings.TofuPlan, error) {
	root, dir, err := locate(h.Home, h.Cwd, r.Dir)
	if err != nil {
		return settings.TofuPlan{}, err
	}
	g := settings.LoadAccess(h.Home, filepath.Join(root, dir))
	if g.AWS == nil {
		return settings.TofuPlan{}, policy.Denied(g.Unavailable["aws"])
	}
	j, err := h.journal(*g.AWS)
	if err != nil {
		return settings.TofuPlan{}, err
	}
	defer j.Close(false)
	target, refused := h.target(root, dir, approve)
	t, err := j.Begin(tofu.Decide(tofu.RulePlan, refused), nil)
	if err != nil {
		return settings.TofuPlan{}, err
	}
	p := settings.TofuPlan{Schema: policy.Schema, ID: "pl-" + strings.ToLower(rand.Text()[:16]), Created: time.Now().UTC(), Root: root, Target: target, Login: *g.AWS,
		Caller: h.Caller, Reason: r.Reason, Variables: r.Variables, Status: settings.PlanPending, Request: t.ID, Key: make([]byte, 32)}
	rand.Read(p.Key)
	err = t.Call("tofu plan", func() error { return h.plan(ctx, &p) })
	out := audit.Outcome{Status: audit.Result(err)}
	if err == nil {
		out.Returned = p.Changes.Names()
	}
	if recordErr := t.Finish(out); recordErr != nil && err == nil {
		err = recordErr
	}
	if err != nil {
		if p.Run != "" {
			os.RemoveAll(p.Path(h.Home))
		}
		return settings.TofuPlan{}, err
	}
	if p.Changes.Empty() {
		p.ID = ""
		return p, os.RemoveAll(p.Path(h.Home))
	}
	return p, settings.SaveTofuPlan(h.Home, p)
}

func (h Tofu) plan(ctx context.Context, p *settings.TofuPlan) error {
	runs := settings.RunsDir(h.Home)
	if err := errors.Join(settings.CheckDir(h.Home, true), settings.ExpirePlans(h.Home), os.MkdirAll(runs, 0700)); err != nil {
		return err
	}
	find := h.find
	if find == nil {
		find = func(ctx context.Context) (tofucli.Tool, error) { return tofucli.Find(ctx, h.Home) }
	}
	tool, err := find(ctx)
	if err != nil {
		return err
	}
	c, err := h.credentials(ctx, p.Login)
	if err != nil {
		return err
	}
	w, err := tofucli.Open(runs, tool, source(*p))
	if err != nil {
		return err
	}
	p.Run, p.Version, w.Tag = w.Name(), tool.Version, tag(*p)
	defer w.Forget()
	if err := w.Prepare(ctx, c); err != nil {
		return h.explain(err)
	}
	if p.Files, err = w.Digest(); err != nil {
		return err
	}
	data, err := w.Plan(ctx, c, false, p.Variables...)
	if err != nil {
		return h.explain(err)
	}
	if p.Changes, err = tofu.Parse(data); err != nil {
		return err
	}
	p.Digest = p.Changes.Digest(p.Key)
	return nil
}

// Apply runs a reviewed plan once. It plans again first, because AWS or the
// state may have changed since the review.
func (h Tofu) Apply(ctx context.Context, id, profile string, confirm func(settings.TofuPlan) error) (settings.TofuPlan, error) {
	if h.Caller != session.Person {
		return settings.TofuPlan{}, errPerson
	}
	p, err := settings.ReadTofuPlan(h.Home, id)
	if err != nil {
		return p, err
	}
	switch {
	case p.Status != settings.PlanPending:
		return p, fmt.Errorf("this plan was already used (%s). Run permit plan again", p.Status)
	case p.Expired():
		return p, errors.New("this plan is older than a day. Run permit plan again")
	}
	if saved, err := settings.ReadTarget(h.Home, p.Root, p.Target.Dir); err != nil || !reflect.DeepEqual(saved, p.Target) {
		return p, errors.New("the approval of this directory changed after the plan. Run permit plan again")
	}
	if profile != "" {
		// Another role of the same account may apply. The account is checked.
		p.Login.Profile, p.Login.RoleID = profile, ""
	}
	if err := p.Login.ValidateLocal(); err != nil {
		return p, err
	}
	j, err := h.journal(p.Login)
	if err != nil {
		return p, err
	}
	defer j.Close(false)
	t, err := j.Begin(tofu.Decide(tofu.RuleApply, confirm(p)), p.Changes.Names())
	if err != nil {
		return p, err
	}
	// Spent before the first call, so that a crash cannot lead to a second run.
	p.Status = settings.PlanStarted
	if err := settings.SaveTofuPlan(h.Home, p); err != nil {
		return p, errors.Join(err, t.Finish(audit.Outcome{Status: "failed"}))
	}
	keep := false
	err = t.Call("tofu apply", func() (err error) { keep, err = h.apply(ctx, &p); return err })
	recordErr := t.Finish(audit.Outcome{Status: audit.Result(err)})
	saveErr := settings.SaveTofuPlan(h.Home, p)
	if !keep {
		saveErr = errors.Join(saveErr, os.RemoveAll(p.Path(h.Home)))
	}
	if err == nil && (recordErr != nil || saveErr != nil) {
		err = errors.New("The changes were applied, but Permit could not record the outcome")
	}
	return p, err
}

func (h Tofu) apply(ctx context.Context, p *settings.TofuPlan) (keep bool, err error) {
	p.Status = settings.PlanFailed
	c, err := h.credentials(ctx, p.Login)
	if err != nil {
		return false, err
	}
	w, err := tofucli.Reopen(p.Path(h.Home), source(*p))
	if err != nil {
		return false, err
	}
	w.Tag = tag(*p)
	defer w.Forget()
	if files, err := w.Digest(); err != nil || files != p.Files {
		return false, errors.New("the private copy of this plan changed. Nothing was applied. Run permit plan again")
	}
	data, err := w.Plan(ctx, c, true, p.Variables...)
	if err != nil {
		return false, fmt.Errorf("%w\nNothing was applied", h.explain(err))
	}
	again, err := tofu.Parse(data)
	if err != nil {
		return false, err
	}
	if again.Digest(p.Key) != p.Digest {
		p.Status = settings.PlanChanged
		return false, errors.New("Permit stopped: the changes are no longer the ones you reviewed. Nothing was applied. Run permit plan again")
	}
	if err := w.Apply(ctx, c); err != nil {
		if path, unsaved := w.Unsaved(); unsaved {
			return true, fmt.Errorf("%w\nSome changes may be done, and OpenTofu could not save its state. Keep this file and restore it with tofu state push:\n%s", h.explain(err), path)
		}
		return false, fmt.Errorf("%w\nSome changes may be done. Run permit plan to see what is left", h.explain(err))
	}
	p.Status = settings.PlanApplied
	return false, nil
}

func source(p settings.TofuPlan) tofucli.Source {
	return tofucli.Source{Checkout: p.Root, Dir: p.Target.Dir, Lock: p.Target.Lock, Backend: p.Target.Backend, Workspace: p.Target.Workspace}
}

// tag lets CloudTrail connect each request with the plan.
func tag(p settings.TofuPlan) string { return "permit/" + p.ID }

func (h Tofu) journal(s aws.Scope) (*audit.Journal, error) {
	return audit.OpenDirect(h.Home, h.Cwd, audit.SessionInfo{Agent: h.Caller, Account: s.Account[8:], Region: s.Region, Effective: audit.Evidence(tofu.Rules())})
}

func (h Tofu) credentials(ctx context.Context, s aws.Scope) (tofucli.Credentials, error) {
	if h.login != nil {
		return h.login(ctx, s)
	}
	b, err := openAWS(ctx, h.Home, s)
	if err != nil {
		return tofucli.Credentials{}, err
	}
	if _, err := b.verifyIdentity(); err != nil {
		return tofucli.Credentials{}, err
	}
	cli, err := awscli.TrustedCLI()
	if err != nil {
		return tofucli.Credentials{}, err
	}
	login, err := awscli.ExportLogin(ctx, h.Home, cli, s.Profile)
	return tofucli.Credentials{AccessKeyID: login.AccessKeyId, SecretAccessKey: login.SecretAccessKey, SessionToken: login.SessionToken, Region: s.Region}, err
}

// explain keeps OpenTofu's own words for the person. They can contain a secret
// that an agent's configuration asked for.
func (h Tofu) explain(err error) error {
	var f *tofucli.Failure
	if !errors.As(err, &f) {
		return err
	}
	text := f.Errors.Text()
	if text == "" {
		text = tofu.Printable(f.Other)
	}
	if h.Caller != session.Person {
		if text = f.Errors.ForAgent(); text == "" {
			text = "no place given"
		}
	}
	if f.Refused {
		text += "\nThe configuration tried to reach a host other than AWS, which Permit blocks"
	}
	return fmt.Errorf("%s\n%s", f.Error(), text)
}

// locate finds the checkout around an OpenTofu directory.
func locate(home, cwd, dir string) (root, rel string, err error) {
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(cwd, dir)
	}
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return "", "", policy.UsageError("no such directory")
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
	if session.Contains(root, home) {
		return "", "", policy.UsageError("choose a directory below a checkout, not your home directory")
	}
	rel, err = filepath.Rel(root, dir)
	return root, rel, err
}

// target compares the directory with its approval. An agent can edit the lock
// file and what tofu init recorded, so each difference goes to a person.
func (h Tofu) target(root, dir string, approve func(TargetReview) error) (tofu.Target, error) {
	current, err := inspect(root, dir)
	if err != nil {
		return current, policy.UsageError(err.Error())
	}
	saved, err := settings.ReadTarget(h.Home, root, dir)
	if err == nil && reflect.DeepEqual(saved, current) {
		return current, nil
	}
	if err != nil && !errors.Is(err, settings.ErrNoTarget) {
		return current, err
	}
	if h.Caller != session.Person || approve == nil {
		return current, errTarget
	}
	review := TargetReview{Current: current}
	if err == nil {
		review.Saved = &saved
	}
	if err := approve(review); err != nil {
		return current, err
	}
	return current, settings.SaveTarget(h.Home, root, current)
}

func inspect(root, dir string) (tofu.Target, error) {
	from, err := os.OpenRoot(filepath.Join(root, dir))
	if err != nil {
		return tofu.Target{}, errors.New("cannot open this directory")
	}
	defer from.Close()
	read := func(name string) ([]byte, error) {
		f, err := from.Open(name)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		} else if err != nil {
			return nil, fmt.Errorf("cannot read %s", name)
		}
		defer f.Close()
		if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			return nil, fmt.Errorf("cannot read %s", name)
		}
		return io.ReadAll(io.LimitReader(f, 1<<20))
	}
	t := tofu.Target{Dir: dir, Workspace: "default"}
	lock, err := read(tofucli.LockFile)
	if err != nil {
		return t, err
	}
	if t.Providers, err = tofu.Providers(lock); err != nil {
		return t, err
	}
	t.Lock = tofucli.Digest(lock)
	recorded, err := read(".terraform/terraform.tfstate")
	if err != nil {
		return t, err
	}
	if t.Backend, err = tofu.InstalledBackend(recorded, filepath.Join(root, dir)); err != nil {
		return t, err
	}
	if path, ok := t.Backend.Config["path"].(string); ok && t.Backend.Type == "local" {
		// OpenTofu overwrites this file, so it must not be just any file.
		if rel, err := filepath.Rel(root, path); err != nil || !filepath.IsLocal(rel) || !strings.HasSuffix(path, ".tfstate") {
			return t, errors.New("a local state must be a .tfstate file inside the checkout")
		}
	}
	name, err := read(".terraform/environment")
	if err != nil {
		return t, err
	}
	if len(name) > 0 {
		t.Workspace = strings.TrimSpace(string(name))
	}
	return t, t.Valid()
}
