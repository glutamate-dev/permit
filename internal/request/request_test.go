package request

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/tofu"
)

func command(args ...string) Request {
	return Request{ID: "ap-abcdefgh", Kind: Command, Status: Waiting, Created: time.Now(), Updated: time.Now(), Profile: "demo", Region: "eu-central-1", Args: args}
}

func TestValid(t *testing.T) {
	good := command("ecs", "stop-task", "--task=x")
	if !good.Valid() {
		t.Fatal(good)
	}
	for name, change := range map[string]func(*Request){
		"id":           func(r *Request) { r.ID = "../x" },
		"profile":      func(r *Request) { r.Profile = "--x" },
		"no region":    func(r *Request) { r.Region = "" },
		"another form": func(r *Request) { r.Args = []string{"ecs", "stop-task", "--task", "x"} },
		"own login":    func(r *Request) { r.Args = append(r.Args, "--profile=admin") },
		"kind":         func(r *Request) { r.Kind = "all" },
		"allow":        func(r *Request) { r.Kind, r.Names = Allow, []string{"ecs stop-task"} },
		"deny":         func(r *Request) { r.Kind = Deny },
		"directory":    func(r *Request) { r.Kind = Directory },
		"plan":         func(r *Request) { r.Kind = Plan },
	} {
		r := good
		if change(&r); r.Valid() {
			t.Error(name)
		}
	}
	place := Place{Root: "/x", Target: tofu.Target{Dir: "infra", Workspace: "default", Lock: strings.Repeat("0", 64), Backend: tofu.Backend{Type: "local", Config: map[string]any{"path": "/x/infra/terraform.tfstate"}}}}
	if err := place.Target.Valid(); err != nil {
		t.Fatal(err)
	}
	plan := Request{ID: "ap-abcdefgh", Kind: Plan, Status: Planning, Created: time.Now(), Profile: "demo", Changes: &Changes{Place: place}}
	if !plan.Valid() {
		t.Error("planning")
	}
	if plan.Status = Waiting; plan.Valid() {
		t.Error("nothing to apply")
	}
	plan.Changes = &Changes{Place: place, Run: "123", Files: "x", Key: make([]byte, 32), Digest: "y"}
	if !plan.Valid() {
		t.Error("waiting")
	}
	if plan.Changes.Run = "../x"; plan.Valid() {
		t.Error("run")
	}
}

func TestTimePasses(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		status Status
		after  time.Duration
		want   Status
	}{{Waiting, 23 * time.Hour, Waiting}, {Waiting, 25 * time.Hour, Expired}, {Running, time.Minute, Running}, {Running, time.Hour, Unclear}, {Done, 99 * time.Hour, Done}} {
		r := Request{Status: c.status, Created: now, Updated: now}
		if got := r.Now(now.Add(c.after)); got != c.want {
			t.Error(c, got)
		}
		if v := r.View(now.Add(c.after)); v.Status != c.want || v.Text == "" && c.status != Done {
			t.Error(c, v)
		}
	}
}

// An agent sees no answer that belongs to another status, and no field of a
// plan that could show a secret.
func TestView(t *testing.T) {
	r := command("ecs", "stop-task", "--task=x")
	r.Status, r.Answer, r.Result = Done, "worked", []byte(`{}`)
	if v := r.View(time.Now()); v.Text != "worked" || string(v.Result) != "{}" {
		t.Error(v)
	}
	r = Request{ID: "ap-abcdefgh", Kind: Plan, Status: Waiting, Created: time.Now(), Changes: &Changes{Plan: tofu.Plan{Changes: []tofu.Change{{Address: "a.b", Action: tofu.Create, Fields: []tofu.Field{{Path: "input", After: `"computed"`}, {Path: "size", After: `"small"`, Own: true}}}}}}}
	if v := r.View(time.Now()); strings.Contains(v.Text, "computed") || !strings.Contains(v.Text, "small") || !strings.Contains(v.Text, "permit wait ap-abcdefgh") {
		t.Error(v.Text)
	}
}

func TestSame(t *testing.T) {
	a, b := command("ecs", "stop-task", "--task=x"), command("ecs", "stop-task", "--task=x")
	b.ID, b.Reason = "ap-22222222", "other words"
	if !a.Same(b) {
		t.Error("asked twice")
	}
	for name, change := range map[string]func(*Request){
		"args":    func(r *Request) { r.Args = []string{"ecs", "stop-task", "--task=y"} },
		"region":  func(r *Request) { r.Region = "us-east-1" },
		"profile": func(r *Request) { r.Profile = "other" },
	} {
		c := b
		if change(&c); a.Same(c) {
			t.Error(name)
		}
	}
}

func TestChangeSetIsPrivateAndOrdered(t *testing.T) {
	newSet := func() Request {
		r := command()
		r.Kind = ChangeSet
		r.Target = &aws.Profile{Name: r.Profile, Region: r.Region, Account: "123456789012"}
		r.Steps = []Step{
			{Args: []string{"ecs", "stop-task", "--task=one"}},
			{Args: []string{"ecs", "stop-task", "--task=two"}, Preview: &Preview{Subject: "private", Before: "private", After: "private", Previous: "private"}},
		}
		return r
	}
	r := newSet()
	if !r.Valid() || !r.Same(newSet()) {
		t.Fatal(r)
	}
	for name, damage := range map[string]func(*Request){
		"no steps":       func(r *Request) { r.Steps = nil },
		"no account":     func(r *Request) { r.Target = nil },
		"other login":    func(r *Request) { r.Target.Name = "elsewhere" },
		"extra args":     func(r *Request) { r.Args = []string{"ecs", "list-clusters"} },
		"read":           func(r *Request) { r.Steps[0].Args = []string{"logs", "filter-log-events", "--log-group-name=log"} },
		"reviewed twice": func(r *Request) { r.Steps[0].Status = Done },
		"preselected":    func(r *Request) { r.Selected = []int{2} },
		"unbound revision": func(r *Request) {
			r.Steps[1].Args = []string{"ecs", "update-service", "--service=web", "--task-definition=@previous"}
		},
		"unrelated undo": func(r *Request) {
			r.Steps[1].Preview.Undo = []string{"rds", "delete-db-instance", "--db-instance-identifier=x"}
		},
		"wrong order":   func(r *Request) { r.Status = Running; r.Steps[1].Status = Done },
		"false success": func(r *Request) { r.Status = Done },
	} {
		other := newSet()
		damage(&other)
		if other.Valid() {
			t.Error("accepted", name)
		}
	}
	other := newSet()
	other.Steps[1].Preview.Before = "other"
	if other.Same(r) {
		t.Error("reused a stale review")
	}
	now := time.Now()
	r.Status = Running
	r.Steps[0].Status, r.Steps[1].Status = Done, Running
	v := r.View(now.Add(time.Hour))
	raw, _ := json.Marshal(v)
	if !r.Valid() || v.Status != Unclear || !strings.Contains(v.Text, "step 2") || strings.Contains(string(raw), "private") {
		t.Error(string(raw))
	}
}
