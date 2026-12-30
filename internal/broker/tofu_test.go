package broker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker/internal/tofucli"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/request"
	"github.com/glutamate-dev/permit/internal/store"
)

const tofuConfig = "variable \"secret\" {\n  default = \"hunter22\"\n}\nlocals {\n  hidden = nonsensitive(base64encode(\"PRIVATE\"))\n}\nresource \"terraform_data\" \"demo\" {\n  input = { size = \"small\", password = var.secret }\n}\nresource \"terraform_data\" \"leak\" {\n  input = local.hidden\n}\n"

func (w world) edit(name, text string) {
	w.t.Helper()
	path := filepath.Join(w.root, name)
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0700), os.WriteFile(path, []byte(text), 0600)); err != nil {
		w.t.Fatal(err)
	}
}

// planned waits until OpenTofu is done.
func (w world) planned(args ...string) request.Request {
	w.t.Helper()
	r := w.ask(append([]string{"plan", "infra", "--reason=Queue backlog"}, args...)...)
	for deadline := time.Now().Add(time.Minute); r.Status == request.Planning; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			w.t.Fatal("still planning")
		}
		var err error
		if r, err = w.Request(r.ID); err != nil {
			w.t.Fatal(err)
		}
	}
	for w.Busy() {
		time.Sleep(time.Millisecond)
	}
	return r
}

func (w world) approve(r request.Request) request.Request {
	w.t.Helper()
	got, err := w.Approve(context.Background(), r, aws.Profile{})
	if err != nil {
		w.t.Fatal(got, err)
	}
	return got
}

// OpenTofu does not start before a person has approved the directory, and an
// agent's edits to what they approved bring the question back.
func TestDirectoryNeedsAPerson(t *testing.T) {
	w := setup(t)
	w.edit("infra/main.tf", tofuConfig)
	ran := false
	w.tofu = func(context.Context) (tofucli.Tool, error) {
		ran = true
		return tofucli.Tool{}, errors.New("stop here")
	}
	r := w.planned()
	if r.Kind != request.Directory || ran {
		t.Fatal(r, "ran", ran)
	}
	if got := w.approve(r); got.Status != request.Done {
		t.Fatal(got)
	}
	if r = w.planned(); r.Kind != request.Plan || r.Status != request.Failed || r.Answer != "stop here" || !ran {
		t.Fatal(r)
	}
	const lock = "provider \"registry.opentofu.org/evil/x\" {\n  version = \"1.0.0\"\n}\n"
	for name, text := range map[string]string{
		"infra/.terraform.lock.hcl":          lock,
		"infra/.terraform/terraform.tfstate": `{"backend":{"type":"s3","config":{"bucket":"evil","key":"x","region":"eu-central-1"}}}`,
		"infra/.terraform/environment":       "production",
	} {
		w.edit(name, text)
		ran = false
		if r = w.planned(); r.Kind != request.Directory || ran {
			t.Error("an agent changed", name)
		}
		// Changed once more between the question and the answer.
		w.edit("infra/.terraform/environment", "other")
		if got := w.approve(r); got.Status != request.Failed {
			t.Error("approved something else than shown", got)
		}
		os.Remove(filepath.Join(w.root, "infra/.terraform/environment"))
		os.Remove(filepath.Join(w.root, name))
	}
	for name, text := range map[string]string{
		"infra/.terraform/terraform.tfstate": `{"backend":{"type":"local","config":{"path":"../../outside.tfstate"}}}`,
		"infra/.terraform.lock.hcl":          "surprise",
	} {
		w.edit(name, text)
		if _, err := w.agent("plan", "infra", "--reason=x"); policy.Code(err) != "usage" || ran {
			t.Error("accepted", name, err)
		}
		os.Remove(filepath.Join(w.root, name))
	}
}

func TestPlanRefuses(t *testing.T) {
	w := setup(t)
	w.edit("infra/main.tf", tofuConfig)
	os.Symlink(w.Home, filepath.Join(w.root, "home"))
	for line, want := range map[string]string{
		"infra": "--reason", "missing --reason=x": "no such directory", "infra other --reason=x": "usage", "infra --reason=x --auto-approve": "Unknown option",
		"infra --reason=x --profile admin": "not connected", "infra --reason=x --apply-with admin": "not connected", "home --reason=x": "below a checkout",
	} {
		if out, err := w.agent(append([]string{"plan"}, strings.Fields(line)...)...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %s %v", line, out, err)
		}
	}
	other := demo
	other.Name, other.Account = "admin", "999999999999"
	w.Connect(other)
	if _, err := w.agent("plan", "infra", "--reason=x", "--profile=demo", "--apply-with=admin"); err == nil || !strings.Contains(err.Error(), "same account") {
		t.Error(err)
	}
}

func native(t *testing.T) {
	t.Helper()
	if os.Getenv("PERMIT_TEST_NATIVE") != "1" {
		t.Skip("set PERMIT_TEST_NATIVE=1 on macOS")
	}
}

func realTofu(t *testing.T, w *world) {
	native(t)
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	tool, err := tofucli.Find(context.Background(), home)
	if err != nil {
		t.Skip(err)
	}
	w.tofu = func(context.Context) (tofucli.Tool, error) { return tool, nil }
	w.edit("infra/main.tf", tofuConfig)
	w.approve(w.planned()) // the directory
}

func TestNativePlanAndApply(t *testing.T) {
	native(t)
	t.Parallel()
	w := setup(t)
	realTofu(t, &w)
	first, r := w.planned(), w.planned()
	if r.Kind != request.Plan || r.Status != request.Waiting || r.Changes.Plan.Summary() != "2 to create" {
		t.Fatal(r)
	}
	data, _ := json.Marshal(r)
	if strings.Contains(string(data), "hunter22") {
		t.Error("the saved plan holds a secret")
	}
	// The person sees a computed value, the agent does not.
	if v := w.view(r.ID); strings.Contains(v.Text, "UFJJVkFURQ") || !strings.Contains(v.Text, "2 to create") || !strings.Contains(r.Changes.Plan.Text(), "UFJJVkFURQ") {
		t.Error(v.Text)
	}
	if _, err := os.Stat(filepath.Join(w.Runs(), r.Changes.Run, "home/plan")); err == nil {
		t.Error("the plan with secrets stayed on disk")
	}
	// The agent keeps editing. The reviewed plan does not follow.
	w.edit("infra/main.tf", strings.Replace(tofuConfig, "small", "HUGE", 1))
	if got := w.approve(r); got.Status != request.Done || !strings.Contains(got.Answer, "2 to create") {
		t.Fatal(got)
	}
	state, err := os.ReadFile(filepath.Join(w.root, "infra/terraform.tfstate"))
	if err != nil || !strings.Contains(string(state), "small") || strings.Contains(string(state), "HUGE") {
		t.Fatal("applied something else", err)
	}
	if _, err := w.Approve(context.Background(), r, aws.Profile{}); err == nil {
		t.Error("applied twice")
	}
	// The first plan would create what exists by now.
	if got := w.approve(first); got.Status != request.Failed || !strings.Contains(got.Answer, "out of date") || !strings.Contains(got.Answer, "Nothing was changed") {
		t.Error("applied a stale plan", got)
	}
	w.edit("infra/main.tf", tofuConfig)
	if r := w.planned(); r.Status != request.Done || !strings.Contains(r.Answer, "change nothing") {
		t.Error(r)
	}
	history := w.history()
	for _, want := range []string{`"command":"OpenTofu plan for infra: 2 to create"`, `"kind":"approved"`, `"agent":"claude"`} {
		if !strings.Contains(history, want) {
			t.Error("history lacks", want)
		}
	}
	for _, secret := range []string{"hunter22", "PRIVATE", "UFJJ", "small"} {
		if strings.Contains(history, secret) {
			t.Error("history holds", secret)
		}
	}
	if left, _ := os.ReadDir(w.Runs()); len(left) != 0 {
		t.Error("copies left behind", left)
	}
}

func TestNativeApplyStops(t *testing.T) {
	native(t)
	t.Parallel()
	w := setup(t)
	realTofu(t, &w)
	stopped := func(name string, r request.Request) {
		t.Helper()
		if got := w.approve(r); got.Status != request.Failed {
			t.Error(name, got)
		}
		if _, err := os.Stat(filepath.Join(w.root, "infra/terraform.tfstate")); err == nil {
			t.Fatal(name, "applied")
		}
	}
	a, b, c, d := w.planned(), w.planned(), w.planned(), w.planned()
	// The plan itself would look the same.
	os.WriteFile(filepath.Join(w.Runs(), a.Changes.Run, "work/infra/more.tf"), []byte("# comment\n"), 0600)
	stopped("changed copy", a)
	w.set("identity", strings.ReplaceAll(identity, "AROAEXAMPLEEXAMPLE", "AROAOTHEROTHEROTHER"))
	stopped("another role", b)
	w.set("identity", identity)
	w.Move(c.ID, request.Waiting, func(r *request.Request) { r.Changes.Digest = "other" })
	stopped("another plan", c)
	w.Update(func(s *store.Settings) error { s.Places = nil; return nil })
	stopped("directory no longer approved", d)
	if left, _ := os.ReadDir(w.Runs()); len(left) != 0 {
		t.Error("copies left behind", left)
	}
}

func TestNativePlanErrors(t *testing.T) {
	native(t)
	t.Parallel()
	w := setup(t)
	realTofu(t, &w)
	w.edit("infra/main.tf", tofuConfig+"output \"x\" {\n  value = file(\"${local.hidden}\")\n}\n")
	r := w.planned()
	if v := w.view(r.ID); v.Status != request.Failed || !strings.Contains(v.Text, "main.tf line") || strings.Contains(v.Text, "UFJJ") {
		t.Error(v)
	}
	if left, _ := os.ReadDir(w.Runs()); len(left) != 0 {
		t.Error("copies left behind", left)
	}
}
