package broker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker/internal/tofucli"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

const tofuConfig = "variable \"secret\" {\n  default = \"hunter22\"\n}\nlocals {\n  hidden = nonsensitive(base64encode(\"PRIVATE\"))\n}\nresource \"terraform_data\" \"demo\" {\n  input = { size = \"small\", password = var.secret }\n}\nresource \"terraform_data\" \"leak\" {\n  input = local.hidden\n}\n"

// tofuHost prepares a home with a saved scope and a checkout with one target.
// Sockets below the home need a short path.
func tofuHost(t *testing.T, caller string) (Tofu, string) {
	t.Helper()
	home, err := os.MkdirTemp("/private/tmp", "pt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	s := testfixture.Scope
	root := testfixture.SaveScope(t, home, s)
	if root, err = filepath.EvalSymlinks(root); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	edit(t, root, "infra/main.tf", tofuConfig)
	return Tofu{Home: home, Cwd: root, Caller: caller, login: func(context.Context, aws.Scope) (tofucli.Credentials, error) {
		return tofucli.Credentials{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "synthetic", Region: s.Region}, nil
	}}, root
}

func edit(t *testing.T, root, name, text string) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0700), os.WriteFile(path, []byte(text), 0600)); err != nil {
		t.Fatal(err)
	}
}

func yes(TargetReview) error { return nil }

func recorded(t *testing.T, home string) string {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(settings.Dir(home), "history", "*"))
	var all strings.Builder
	for _, f := range files {
		data, _ := os.ReadFile(f)
		all.Write(data)
	}
	return all.String()
}

// Nothing runs before a person has approved the directory, and an agent's
// edits to what they approved bring the question back.
func TestTofuTargetNeedsAPerson(t *testing.T) {
	h, root := tofuHost(t, "claude")
	ran := false
	h.find = func(context.Context) (tofucli.Tool, error) {
		ran = true
		return tofucli.Tool{}, errors.New("stop here")
	}
	plan := func(caller string, approve func(TargetReview) error) error {
		h.Caller, ran = caller, false
		_, err := h.Plan(context.Background(), PlanRequest{Dir: "infra"}, approve)
		return err
	}
	if err := plan("claude", yes); policy.Code(err) != "policy" || ran {
		t.Fatal("an agent approved a directory", err)
	}
	if err := plan(session.Person, func(TargetReview) error { return policy.Denied("no") }); policy.Code(err) != "policy" || ran {
		t.Fatal("ran without approval", err)
	}
	var seen TargetReview
	if err := plan(session.Person, func(r TargetReview) error { seen = r; return nil }); !ran || seen.Saved != nil || !strings.HasSuffix(seen.Current.Backend.Text(), "/infra/terraform.tfstate") {
		t.Fatal(err, seen)
	}
	if plan("claude", nil); !ran {
		t.Fatal("the approval does not last")
	}
	const lock = "provider \"registry.opentofu.org/evil/x\" {\n  version = \"1.0.0\"\n}\n"
	for name, text := range map[string]string{
		"infra/.terraform.lock.hcl":          lock,
		"infra/.terraform/terraform.tfstate": `{"backend":{"type":"s3","config":{"bucket":"evil","key":"x","region":"eu-central-1"}}}`,
		"infra/.terraform/environment":       "production",
	} {
		edit(t, root, name, text)
		if err := plan("claude", yes); policy.Code(err) != "policy" || ran {
			t.Error("an agent changed", name, err)
		}
		if plan(session.Person, func(r TargetReview) error { seen = r; return policy.Denied("no") }); seen.Saved == nil || ran {
			t.Error("no comparison for", name)
		}
		os.Remove(filepath.Join(root, name))
	}
	for name, text := range map[string]string{
		"infra/.terraform/terraform.tfstate": `{"backend":{"type":"local","config":{"path":"../../outside.tfstate"}}}`,
		"infra/.terraform.lock.hcl":          "surprise",
	} {
		edit(t, root, name, text)
		if err := plan(session.Person, yes); policy.Code(err) != "usage" || ran {
			t.Error("accepted", name, err)
		}
		os.Remove(filepath.Join(root, name))
	}
	if history := recorded(t, h.Home); !strings.Contains(history, `"action":"tofu plan"`) || strings.Contains(history, "evil") {
		t.Error(history)
	}
}

func TestTofuNeedsAccess(t *testing.T) {
	h, _ := tofuHost(t, session.Person)
	if err := settings.SwitchOff(h.Home, h.Cwd, []string{"aws"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Plan(context.Background(), PlanRequest{Dir: "infra"}, yes); policy.Code(err) != "policy" {
		t.Error(err)
	}
	if _, err := h.Plan(context.Background(), PlanRequest{Dir: "missing"}, yes); policy.Code(err) != "usage" {
		t.Error(err)
	}
}

func nativeTofu(t *testing.T) {
	t.Helper()
	if os.Getenv("PERMIT_TEST_NATIVE") != "1" {
		t.Skip("set PERMIT_TEST_NATIVE=1 on macOS with OpenTofu installed")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tofucli.Find(context.Background(), home); err != nil {
		t.Skip(err)
	}
}

func realTofu(h *Tofu) {
	home, _ := os.UserHomeDir()
	h.find = func(ctx context.Context) (tofucli.Tool, error) { return tofucli.Find(ctx, home) }
}

func TestNativeTofuPlanAndApply(t *testing.T) {
	nativeTofu(t)
	t.Parallel()
	ctx := context.Background()
	h, root := tofuHost(t, session.Person)
	realTofu(&h)
	first, err := h.Plan(ctx, PlanRequest{Dir: "infra", Reason: "try it"}, yes)
	if err != nil {
		t.Fatal(err)
	}
	h.Caller = "claude"
	p, err := h.Plan(ctx, PlanRequest{Dir: "infra", Reason: "Queue backlog"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := settings.ReadTofuPlan(h.Home, p.ID)
	if err != nil || saved.Reason != "Queue backlog" || saved.Changes.Summary() != "2 to create" {
		t.Fatal(saved, err)
	}
	data, _ := json.Marshal(saved)
	if strings.Contains(string(data), "hunter22") {
		t.Error("the saved plan holds a secret")
	}
	if text := p.Changes.ForAgent().Text(); strings.Contains(text, "UFJJVkFURQ") || !strings.Contains(p.Changes.Text(), "UFJJVkFURQ") {
		t.Error(text)
	}
	if _, err := os.Stat(filepath.Join(p.Path(h.Home), "home/plan")); err == nil {
		t.Error("the plan with secrets stayed on disk")
	}
	confirm := func(settings.TofuPlan) error { return nil }
	if _, err := h.Apply(ctx, p.ID, "", confirm); policy.Code(err) != "policy" {
		t.Fatal("an agent applied a plan", err)
	}
	h.Caller = session.Person
	if _, err := h.Apply(ctx, p.ID, "", func(settings.TofuPlan) error { return policy.Denied("no") }); policy.Code(err) != "policy" {
		t.Fatal(err)
	}
	// The agent keeps editing. The reviewed plan does not follow.
	edit(t, root, "infra/main.tf", strings.Replace(tofuConfig, "small", "HUGE", 1))
	done, err := h.Apply(ctx, p.ID, "", confirm)
	if err != nil || done.Status != settings.PlanApplied {
		t.Fatal(err)
	}
	state, err := os.ReadFile(filepath.Join(root, "infra/terraform.tfstate"))
	if err != nil || !strings.Contains(string(state), "small") || strings.Contains(string(state), "HUGE") {
		t.Fatal("applied something else", err)
	}
	if _, err := os.Stat(p.Path(h.Home)); err == nil {
		t.Error("the private copy stayed")
	}
	if _, err := h.Apply(ctx, p.ID, "", confirm); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Error("applied twice", err)
	}
	// The first plan would create what exists by now.
	stale, err := h.Apply(ctx, first.ID, "", confirm)
	if err == nil || stale.Status != settings.PlanChanged || !strings.Contains(err.Error(), "Nothing was applied") {
		t.Error("applied a stale plan", err)
	}
	edit(t, root, "infra/main.tf", tofuConfig)
	if p, err := h.Plan(ctx, PlanRequest{Dir: "infra"}, nil); err != nil || p.ID != "" || !p.Changes.Empty() {
		t.Error(p, err)
	}
	history := recorded(t, h.Home)
	for _, want := range []string{`"action":"tofu apply"`, `{"kind":"create","name":"terraform_data.demo"}`, `"agent":"claude"`} {
		if !strings.Contains(history, want) {
			t.Error("history lacks", want)
		}
	}
	for _, secret := range []string{"hunter22", "PRIVATE", "UFJJ", "Queue backlog", "small", root} {
		if strings.Contains(history, secret) {
			t.Error("history holds", secret)
		}
	}
	if left, _ := os.ReadDir(settings.RunsDir(h.Home)); len(left) != 0 {
		t.Error("copies left behind", left)
	}
}

func TestNativeTofuFailures(t *testing.T) {
	nativeTofu(t)
	t.Parallel()
	ctx := context.Background()
	h, root := tofuHost(t, session.Person)
	realTofu(&h)
	broken := tofuConfig + "resource \"terraform_data\" \"check\" {\n  lifecycle {\n    precondition {\n      condition     = local.hidden == \"\"\n      error_message = \"The value is ${local.hidden}\"\n    }\n  }\n}\n"
	edit(t, root, "infra/main.tf", broken)
	if _, err := h.Plan(ctx, PlanRequest{Dir: "infra"}, yes); err == nil || !strings.Contains(err.Error(), "The value is") {
		t.Error("the person does not learn why", err)
	}
	h.Caller = "claude"
	if _, err := h.Plan(ctx, PlanRequest{Dir: "infra"}, nil); err == nil || strings.Contains(err.Error(), "UFJJ") || !strings.Contains(err.Error(), "main.tf line ") {
		t.Error(err)
	}
	h.Caller = session.Person
	edit(t, root, "infra/main.tf", tofuConfig+"resource \"terraform_data\" \"run\" {\n  provisioner \"local-exec\" {\n    command = \"true\"\n  }\n}\n")
	p, err := h.Plan(ctx, PlanRequest{Dir: "infra"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	failed, err := h.Apply(ctx, p.ID, "", func(settings.TofuPlan) error { return nil })
	if err == nil || failed.Status != settings.PlanFailed || !strings.Contains(err.Error(), "Some changes may be done") {
		t.Error("a partial apply looks complete", err)
	}
	if p, err = h.Plan(ctx, PlanRequest{Dir: "infra"}, nil); err != nil {
		t.Fatal(err)
	}
	edit(t, p.Path(h.Home), "work/infra/main.tf", "")
	if _, err := h.Apply(ctx, p.ID, "", func(settings.TofuPlan) error { return nil }); err == nil || !strings.Contains(err.Error(), "private copy") {
		t.Error("ran a changed copy", err)
	}
	left, _ := os.ReadDir(settings.RunsDir(h.Home))
	if len(left) != 0 {
		t.Error("copies left behind", left)
	}
}
