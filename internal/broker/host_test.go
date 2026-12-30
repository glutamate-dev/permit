package broker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/broker/internal/tofucli"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/request"
	"github.com/glutamate-dev/permit/internal/store"
)

var demo = aws.Profile{Name: "demo", Account: "123456789012", Region: "eu-central-1", RoleID: "AROAEXAMPLEEXAMPLE", Role: "ReadOnly"}

const identity = `{"Account":"123456789012","UserId":"AROAEXAMPLEEXAMPLE:person@example.com","Arn":"arn:aws:sts::123456789012:assumed-role/ReadOnly/person@example.com"}`

// fakeAWS stands in for the AWS CLI. Its answers are files that a test can
// change.
const fakeAWS = `#!/bin/sh
cd "$(dirname "$0")"
echo "$*" >> calls
case "$*" in
*get-caller-identity*) cat identity ;;
*list-profiles*) echo demo; echo admin ;;
*"configure get region"*) echo eu-central-1 ;;
*export-credentials*) echo '{"Version":1,"AccessKeyId":"AKIAIOSFODNN7EXAMPLE","SecretAccessKey":"synthetic","SessionToken":"synthetic"}' ;;
*--no-sign-request*) if [ -e options ]; then cat options >&2; exit 252; fi; echo 'Could not connect' >&2; exit 255 ;;
*) cat answer; [ -e error ] && cat error >&2; exit "$(cat code)" ;;
esac
`

type world struct {
	Host
	t        *testing.T
	dir      string // of the fake CLI
	root     string // a checkout
	notified *atomic.Int32
}

// setup prepares a home with one connected profile. Sockets of OpenTofu need a
// short path.
func setup(t *testing.T) world {
	t.Helper()
	home, err := os.MkdirTemp("/private/tmp", "pt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	w := world{t: t, dir: filepath.Join(home, "cli"), root: filepath.Join(home, "checkout"), notified: new(atomic.Int32)}
	w.Host = NewHost(home)
	w.cli = func() (awscli.CLI, error) { return awscli.CLI{Path: filepath.Join(w.dir, "aws"), Home: home}, nil }
	w.tofu = func(context.Context) (tofucli.Tool, error) { return tofucli.Tool{}, errors.New("stop here") }
	w.notify = func() { w.notified.Add(1) }
	if err := errors.Join(w.Create(), os.MkdirAll(filepath.Join(w.root, ".git"), 0700), os.Mkdir(w.dir, 0700), os.WriteFile(filepath.Join(w.dir, "aws"), []byte(fakeAWS), 0700)); err != nil {
		t.Fatal(err)
	}
	w.set("identity", identity)
	w.answer(`{"ok":true}`, "", "0")
	if err := w.Connect(demo); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w world) set(name, text string) {
	w.t.Helper()
	if err := os.WriteFile(filepath.Join(w.dir, name), []byte(text), 0600); err != nil {
		w.t.Fatal(err)
	}
}

func (w world) answer(out, diagnostic, code string) {
	w.t.Helper()
	w.set("answer", out)
	w.set("error", diagnostic)
	w.set("code", code)
}

// calls returns what reached the CLI since the last time.
func (w world) calls() string {
	data, _ := os.ReadFile(filepath.Join(w.dir, "calls"))
	os.Remove(filepath.Join(w.dir, "calls"))
	return string(data)
}

func (w world) history() string {
	files, _ := filepath.Glob(filepath.Join(store.Dir(w.Home), "history", "*"))
	var all string
	for _, f := range files {
		data, _ := os.ReadFile(f)
		all += string(data)
	}
	return all
}

func (w world) agent(args ...string) (string, error) {
	w.t.Helper()
	data, err := w.Handle(context.Background(), ipc.Request{Args: args, Agent: "claude", Dir: w.root})
	return string(data), err
}

// ask makes a request and returns it as stored.
func (w world) ask(args ...string) request.Request {
	w.t.Helper()
	out, err := w.agent(args...)
	var text Text
	if err != nil || json.Unmarshal([]byte(out), &text) != nil || text.Request == "" {
		w.t.Fatal(args, out, err)
	}
	r, err := w.Request(text.Request)
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

func (w world) view(id string) request.View {
	w.t.Helper()
	out, err := w.agent("status", id)
	var v request.View
	if err != nil || json.Unmarshal([]byte(out), &v) != nil {
		w.t.Fatal(out, err)
	}
	return v
}

func TestRead(t *testing.T) {
	w := setup(t)
	w.answer(`{"clusters":["a"],"password":"hunter22"}`, "", "0")
	out, err := w.agent("aws", "ecs", "list-clusters", "--region", "us-east-1")
	if err != nil || !strings.Contains(out, `"clusters":["a"]`) || strings.Contains(out, "hunter22") {
		t.Fatal(out, err)
	}
	if calls := w.calls(); !strings.HasSuffix(calls, "--profile demo --region us-east-1 --output json --no-cli-pager --color off ecs list-clusters --max-items=1000\n") || strings.Count(calls, "\n") != 2 {
		t.Error(calls)
	}
	// The full answer can name the person who signed in.
	if out, err := w.agent("aws", "sts", "get-caller-identity"); err != nil || strings.Contains(out, "person") || !strings.Contains(out, "123456789012") {
		t.Error(out, err)
	}
	history := w.history()
	if !strings.Contains(history, `"kind":"read","agent":"claude","profile":"demo","command":"ecs list-clusters"`) || strings.Contains(history, "us-east-1") {
		t.Error(history)
	}
}

// Nothing but an allowed read reaches the CLI, and each refusal has a next
// step.
func TestRefusals(t *testing.T) {
	w := setup(t)
	for line, want := range map[string]string{
		"ecs update-service --service x":                "permit ask --reason",
		"ecs update-service --what":                     "permit ask --reason", // the options do not matter
		"logs filter-log-events --log-group-name x":     "permit ask allow",
		"secretsmanager get-secret-value --secret-id x": "never receive",
		"s3 cp a b":                            "exists only in the AWS CLI",
		"s3 ls":                                "s3api list-buckets",
		"sso login":                            "Only the person",
		"s3api get-object --bucket a --key b":  "file on this Mac",
		"ecs list-clusters --profile admin":    "permit ask connect admin",
		"ecs list-clusters --endpoint-url x":   "--endpoint-url",
		"ecs list-klusters":                    "Check the spelling",
		"iam list-roles --path-prefix file://": "$(cat FILE)",
	} {
		out, err := w.agent(append([]string{"aws"}, strings.Fields(line)...)...)
		if err == nil || !strings.Contains(err.Error(), want) || policy.Code(err) == "failed" {
			t.Errorf("%s: %s %v", line, out, err)
		}
	}
	if calls := w.calls(); calls != "" {
		t.Error("ran", calls)
	}
	if history := w.history(); strings.Count(history, `"refused"`) != 8 {
		t.Error(history)
	}
}

func TestReadStops(t *testing.T) {
	w := setup(t)
	read := func() error { _, err := w.agent("aws", "ecs", "list-clusters"); return err }
	for name, id := range map[string]string{
		"another account": strings.ReplaceAll(identity, "123456789012", "999999999999"),
		"another role":    strings.ReplaceAll(identity, "AROAEXAMPLEEXAMPLE", "AROAOTHEROTHEROTHER"),
		"a user":          `{"Account":"123456789012","UserId":"AIDAEXAMPLE","Arn":"arn:aws:iam::123456789012:user/x"}`,
		"no answer":       "",
	} {
		w.set("identity", id)
		if err := read(); err == nil || strings.Contains(w.calls(), "list-clusters") {
			t.Error(name, err)
		}
	}
	w.set("identity", identity)
	w.answer("", "An error occurred (AccessDeniedException) when calling the ListClusters operation: User: arn:aws:sts::123456789012:assumed-role/ReadOnly/person@example.com is not authorized", "254")
	if err := read(); err == nil || !strings.Contains(err.Error(), "AccessDeniedException") || strings.Contains(err.Error(), "person") {
		t.Error(err)
	}
	w.calls()
	// Without history nothing runs.
	os.RemoveAll(filepath.Join(store.Dir(w.Home), "history"))
	if err := read(); !errors.Is(err, store.ErrHistory) || w.calls() != "" {
		t.Error(err)
	}
	// With damaged settings neither.
	os.Mkdir(filepath.Join(store.Dir(w.Home), "history"), 0700)
	os.WriteFile(filepath.Join(store.Dir(w.Home), "settings.json"), []byte("{"), 0600)
	if err := read(); err == nil || w.calls() != "" {
		t.Error(err)
	}
}

func TestApproveCommand(t *testing.T) {
	w := setup(t)
	ctx := context.Background()
	r := w.ask("ask", "--reason", "Tasks are stuck", "--", "aws", "ecs", "update-service", "--service", "api", "--force-new-deployment")
	if again := w.ask("ask", "--reason", "again", "--", "aws", "ecs", "update-service", "--service=api", "--force-new-deployment"); again.ID != r.ID {
		t.Error("asked twice")
	}
	if calls := w.calls(); strings.Contains(calls, "--profile demo") || !strings.Contains(calls, "--endpoint-url http://127.0.0.1:1") {
		t.Error("used the login before the approval", calls)
	}
	if v := w.view(r.ID); v.Status != request.Waiting || w.notified.Load() == 0 {
		t.Error(v)
	}
	w.answer(`{"service":{"status":"ACTIVE","password":"hunter22"}}`, "", "0")
	done, err := w.Approve(ctx, r, aws.Profile{})
	if err != nil || done.Status != request.Done {
		t.Fatal(done, err)
	}
	if calls := w.calls(); strings.Count(calls, "update-service") != 1 || !strings.Contains(calls, "--profile demo --region eu-central-1 --output json --no-cli-pager --color off ecs update-service --service=api --force-new-deployment\n") {
		t.Error(calls)
	}
	if v := w.view(r.ID); v.Status != request.Done || !strings.Contains(string(v.Result), "ACTIVE") || strings.Contains(string(v.Result), "hunter22") {
		t.Error(v)
	}
	if _, err := w.Approve(ctx, r, aws.Profile{}); err == nil || w.calls() != "" {
		t.Error("ran twice", err)
	}
	for _, want := range []string{`"kind":"asked"`, `"kind":"approved"`, `"kind":"done"`, "--force-new-deployment", "Tasks are stuck", r.ID} {
		if !strings.Contains(w.history(), want) {
			t.Error("history lacks", want)
		}
	}
}

// Only a clear answer of AWS counts as "nothing changed".
func TestOutcomes(t *testing.T) {
	w := setup(t)
	for i, c := range []struct {
		diagnostic, code string
		want             request.Status
	}{
		{"An error occurred (InvalidParameterException) when calling the StopTask operation: x", "254", request.Failed},
		{"An error occurred (ServiceUnavailableException) when calling the StopTask operation: x", "254", request.Unclear},
		{"An error occurred (InternalFailure) when calling the StopTask operation: x", "254", request.Unclear},
		{"Read timeout on endpoint URL", "255", request.Unclear},
		{"something else", "254", request.Unclear},
		{"Unknown parameter", "252", request.Failed},
	} {
		w.answer("", c.diagnostic, c.code)
		r := w.ask("ask", "--reason=x", "--", "aws", "ecs", "stop-task", "--task", strings.Repeat("t", i+1))
		w.calls()
		got, err := w.Approve(context.Background(), r, aws.Profile{})
		if err != nil || got.Status != c.want || strings.Count(w.calls(), "stop-task") != 1 {
			t.Error(c, got, err)
		}
		if strings.Contains(got.Answer, "Nothing was changed") != (c.want == request.Failed) {
			t.Error(got.Answer)
		}
	}
}

func TestApprovalStops(t *testing.T) {
	w := setup(t)
	ctx := context.Background()
	ask := func(task string) request.Request {
		return w.ask("ask", "--reason=x", "--", "aws", "ecs", "stop-task", "--task", task)
	}
	stopped := func(name string, r request.Request) {
		t.Helper()
		w.calls()
		got, _ := w.Approve(ctx, r, aws.Profile{})
		if got.Status != request.Failed || strings.Contains(w.calls(), "stop-task") {
			t.Error(name, got)
		}
	}
	a, b, c, d := ask("a"), ask("b"), ask("c"), ask("d")
	w.set("identity", strings.ReplaceAll(identity, "AROAEXAMPLEEXAMPLE", "AROAOTHEROTHEROTHER"))
	stopped("another role", a)
	w.set("identity", identity)
	w.Update(func(s *store.Settings) error { s.Settings = s.With(false, []string{"ecs stop-task"}); return nil })
	stopped("switched off since", b)
	w.Update(func(s *store.Settings) error { s.Deny, s.Profiles = nil, nil; return nil })
	stopped("disconnected since", c)
	w.Connect(demo)
	// The approval must be in the history before the change.
	history := filepath.Join(store.Dir(w.Home), "history")
	os.Rename(history, history+"-gone")
	stopped("no history", d)
	os.Rename(history+"-gone", history)

	e := ask("e")
	if err := w.Decline(e.ID, "use the other cluster"); err != nil {
		t.Fatal(err)
	}
	if v := w.view(e.ID); v.Status != request.Declined || !strings.Contains(v.Text, "use the other cluster") {
		t.Error(v)
	}
	if _, err := w.Approve(ctx, e, aws.Profile{}); err == nil {
		t.Error("approved after the person declined")
	}
}

func TestAskRefuses(t *testing.T) {
	w := setup(t)
	for line, want := range map[string]string{
		"": "usage", "connect": "usage", "everything demo": "usage", "connect demo admin": "usage", "-- aws": "--reason",
		"-- aws ecs stop-task --task x":                                   "--reason",
		"--reason=x -- rm -rf /":                                          "usage",
		"--reason=x -- aws ecs list-clusters":                             "needs no approval",
		"--reason=x -- aws secretsmanager get-secret-value --secret-id x": "never receive",
		"--reason=x -- aws iam create-access-key":                         "never receive",
		"--reason=x -- aws s3api get-object --bucket b --key k out":       "file on this Mac",
		"--reason=x -- aws ecs stop-task --taks x":                        "--taks",
		"--reason=x -- aws ecs stop-task --task x --profile admin":        "not connected",
		"--reason=x -- aws ecs stop-task --task x --cli-input-json {}":    "--cli-input-json",
		"connect missing":                 "no AWS profile missing",
		"disconnect admin":                "not connected",
		"connect admin --region nowhere":  "--region",
		"allow ecs":                       "one AWS operation",
		"--reason=x\x1b[2J connect admin": "--reason",
		"--approve=yes connect admin":     "Unknown option",
		"--reason=x --reason connect":     "usage",
	} {
		if out, err := w.agent(append([]string{"ask"}, strings.Fields(line)...)...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %s %v", line, out, err)
		}
	}
	for _, name := range []string{"ecs update-service", "secretsmanager get-secret-value", "sso logout"} {
		if _, err := w.agent("ask", "allow", name); policy.Code(err) != "refused" {
			t.Error(name, err)
		}
	}
	w.set("options", "aws: [ERROR]: An error occurred (ParamValidation): Parameter validation failed:\nInvalid length\n\nusage: aws")
	if _, err := w.agent("ask", "--reason=x", "--", "aws", "ecs", "stop-task", "--task", "x"); err == nil || !strings.Contains(err.Error(), "Invalid length") || strings.Contains(err.Error(), "usage: aws") {
		t.Error(err)
	}
	if waiting, _ := w.Waiting(); len(waiting) != 0 || w.notified.Load() != 0 {
		t.Error(waiting)
	}
	// An agent has no way to answer.
	for _, line := range []string{"approve ap-abcdefgh", "decline ap-abcdefgh", "on", "off", "log", "helper"} {
		if _, err := w.agent(strings.Fields(line)...); policy.Code(err) != "usage" {
			t.Error(line, err)
		}
	}
}

func TestApproveSettings(t *testing.T) {
	w := setup(t)
	ctx := context.Background()
	admin := demo
	admin.Name = "admin"
	r := w.ask("ask", "connect", "admin")
	if got, _ := w.Approve(ctx, r, aws.Profile{}); got.Status != request.Failed {
		t.Error("connected without a check", got)
	}
	r = w.ask("ask", "connect", "admin")
	if got, _ := w.Approve(ctx, r, demo); got.Status != request.Failed {
		t.Error("connected another profile than shown", got)
	}
	r = w.ask("ask", "connect", "admin")
	if got, err := w.Approve(ctx, r, admin); err != nil || got.Status != request.Done {
		t.Error(got, err)
	}
	if _, err := w.agent("aws", "ecs", "list-clusters"); policy.Code(err) != "usage" || !strings.Contains(err.Error(), "demo, admin") {
		t.Error(err)
	}
	if _, err := w.Approve(ctx, w.ask("ask", "disconnect", "admin"), aws.Profile{}); err != nil {
		t.Error(err)
	}
	logs := []string{"aws", "logs", "filter-log-events", "--log-group-name", "x"}
	if _, err := w.Approve(ctx, w.ask("ask", "allow", "logs filter-log-events"), aws.Profile{}); err != nil {
		t.Error(err)
	}
	if _, err := w.agent(logs...); err != nil {
		t.Error(err)
	}
	if _, err := w.Approve(ctx, w.ask("ask", "deny", "logs filter-log-events", "iam list-users"), aws.Profile{}); err != nil {
		t.Error(err)
	}
	if _, err := w.agent(logs...); policy.Code(err) != "refused" {
		t.Error(err)
	}
	out, err := w.agent("guide")
	if err != nil || !strings.Contains(out, "Switched off by the person: aws iam list-users, aws logs filter-log-events") || !strings.Contains(out, "Also on this Mac: admin") {
		t.Error(out, err)
	}
}

// Names from an agent do not enter the history.
func TestAgentNames(t *testing.T) {
	w := setup(t)
	w.Handle(context.Background(), ipc.Request{Args: []string{"aws", "ecs", "list-clusters"}, Agent: "you approved this"})
	if history := w.history(); !strings.Contains(history, `"agent":"agent"`) {
		t.Error(history)
	}
}
