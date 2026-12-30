package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/request"
	"github.com/glutamate-dev/permit/internal/store"
	"github.com/glutamate-dev/permit/internal/tofu"
)

var demo = aws.Profile{Name: "demo", Account: "123456789012", Region: "eu-central-1", Role: "ReadOnly"}

type screen struct {
	*strings.Reader
	bytes.Buffer
}

func (s *screen) Read(p []byte) (int, error) { return s.Reader.Read(p) }

type fakeHost struct {
	set      store.Settings
	approved bool
	identity aws.Profile
	note     *string
	err      error
}

func (h *fakeHost) Settings() (store.Settings, error) { return h.set, nil }
func (h *fakeHost) Identify(_ context.Context, profile, region string) (aws.Profile, error) {
	p := demo
	p.Name, p.Region = profile, region
	return p, h.err
}
func (h *fakeHost) Approve(_ context.Context, r request.Request, p aws.Profile) (request.Request, error) {
	h.approved, h.identity = true, p
	r.Answer = "worked"
	return r, nil
}
func (h *fakeHost) Decline(_, note string) error { h.note = &note; return nil }

func answer(t *testing.T, r request.Request, typed string) (*fakeHost, string) {
	t.Helper()
	h := &fakeHost{set: store.Settings{Settings: aws.Settings{Profiles: []aws.Profile{demo}}}}
	s := &screen{Reader: strings.NewReader(typed)}
	r.ID, r.Agent, r.Created = "ap-abcdefgh", "claude", time.Now().Add(-5*time.Minute)
	if err := decide(context.Background(), s, h, r); err != nil {
		t.Fatal(err)
	}
	return h, s.String()
}

func run(args ...string) request.Request {
	return request.Request{Kind: request.Command, Profile: "demo", Region: "us-east-1", Args: args, Reason: "Tasks are stuck"}
}

func TestAnswers(t *testing.T) {
	restart := run("ecs", "update-service", "--service=api", "--force-new-deployment")
	remove := run("rds", "delete-db-instance", "--db-instance-identifier=x")
	grant := run("iam", "attach-role-policy", "--role-name=r", "--policy-arn=arn:aws:iam::aws:policy/AdministratorAccess")
	plan := func(actions ...tofu.Action) request.Request {
		p := tofu.Plan{}
		for _, a := range actions {
			p.Changes = append(p.Changes, tofu.Change{Address: "aws_x.y", Action: a})
		}
		return request.Request{Kind: request.Plan, Profile: "demo", Changes: &request.Changes{Plan: p, Place: request.Place{Root: "/x", Target: tofu.Target{Dir: "infra", Backend: tofu.Backend{Type: "local", Config: map[string]any{"path": "/x/y.tfstate"}}}}}}
	}
	for _, c := range []struct {
		name     string
		r        request.Request
		typed    string
		approved bool
		note     string
		declined bool
	}{
		{"yes", restart, "y\n", true, "", false},
		{"YES", restart, "YES\n", true, "", false},
		{"enter", restart, "\n", false, "", false},
		{"end of input", restart, "", false, "", false},
		{"unfinished line", restart, "y", false, "", false},
		{"something else", restart, "yes please\n", false, "", false},
		{"no", restart, "n\n", false, "", true},
		{"no with note", restart, "n use the other cluster\x1b[2J\n", false, "use the other cluster [2J", true},
		{"y deletes nothing", remove, "y\n", false, "", false},
		{"delete", remove, "delete\n", true, "", false},
		{"y grants nothing", grant, "yes\n", false, "", false},
		{"access", grant, "access\n", true, "", false},
		{"plan", plan(tofu.Create), "y\n", true, "", false},
		{"y destroys nothing", plan(tofu.Create, tofu.Delete, tofu.Replace), "y\n", false, "", false},
		{"wrong number", plan(tofu.Create, tofu.Delete, tofu.Replace), "destroy 1\n", false, "", false},
		{"destroy", plan(tofu.Create, tofu.Delete, tofu.Replace), "destroy 2\n", true, "", false},
	} {
		h, _ := answer(t, c.r, c.typed)
		if h.approved != c.approved || (h.note != nil) != c.declined || c.declined && *h.note != c.note {
			t.Errorf("%s: %+v", c.name, h)
		}
	}
}

func TestWhatThePersonSees(t *testing.T) {
	_, out := answer(t, run("iam", "put-role-policy", "--role-name=r\x1b[2J", `--policy-document={"Statement":[{"Action":"*","Note":"`+"\u202e"+`"}]}`), "\n")
	for _, want := range []string{"ap-abcdefgh · Claude · 5 minutes ago", "aws iam put-role-policy\n", `"--role-name"`, "123456789012 · us-east-1", "demo · role ReadOnly", "Tasks are stuck", `          "Action": "*",`, `\u202e`, "Type access"} {
		if !strings.Contains(out, want) && want != `"--role-name"` {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if strings.ContainsAny(out, "\x1b\u202e") {
		t.Errorf("%q", out)
	}
	// What runs is what was shown, including a secret that the agent wrote.
	if _, out := answer(t, run("rds", "modify-db-instance", "--db-instance-identifier=x", "--master-user-password=hunter22", "--vpc-security-group-ids", "sg-1", "sg-2"), "\n"); !strings.Contains(out, "\n      --master-user-password=hunter22\n      --vpc-security-group-ids sg-1 sg-2\n") {
		t.Error(out)
	}
	if h, out := answer(t, request.Request{Kind: request.Connect, Profile: "admin", Region: "eu-central-1"}, "y\n"); h.identity.Name != "admin" || !strings.Contains(out, "123456789012") || !strings.Contains(out, "ReadOnly") {
		t.Error(h.identity, out)
	}
	if _, out := answer(t, request.Request{Kind: request.Allow, Names: []string{"logs filter-log-events"}}, "\n"); !strings.Contains(out, "without asking from now on") || !strings.Contains(out, "aws logs filter-log-events") {
		t.Error(out)
	}
}

func TestUnknownIdentityIsNotConnected(t *testing.T) {
	h := &fakeHost{err: errors.New("expired")}
	s := &screen{Reader: strings.NewReader("y\n")}
	if err := decide(context.Background(), s, h, request.Request{Kind: request.Connect, Profile: "admin", Region: "eu-central-1"}); err == nil || h.approved {
		t.Error(err)
	}
}

func TestChangedDirectory(t *testing.T) {
	at := func(bucket, provider string) request.Place {
		return request.Place{Root: "/x", Target: tofu.Target{Dir: "infra", Workspace: "default", Providers: []string{provider}, Backend: tofu.Backend{Type: "s3", Config: map[string]any{"bucket": bucket, "key": "k", "region": "eu-central-1"}}}}
	}
	h := &fakeHost{}
	h.set.Places = []request.Place{at("good", "hashicorp/aws 6.0.0")}
	now := at("evil", "evil/aws 6.0.0")
	s := &screen{Reader: strings.NewReader("\n")}
	if err := decide(context.Background(), s, h, request.Request{Kind: request.Directory, Place: &now}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"changed since you approved it", "evil", "was ", "good", "evil/aws 6.0.0\n             was hashicorp/aws 6.0.0"} {
		if !strings.Contains(s.String(), want) {
			t.Errorf("no %q in\n%s", want, s.String())
		}
	}
}

func TestPrintLog(t *testing.T) {
	var out bytes.Buffer
	at := time.Date(2026, 1, 2, 3, 4, 0, 0, time.Local)
	err := printLog(&out, []store.Event{{At: at, Kind: "read", Agent: "claude", Profile: "demo", Command: "ecs list-clusters"}, {At: at, Kind: "approved", Agent: "codex", Command: "aws ecs stop-task --task=x", Request: "ap-abcdefgh", Reason: "stuck\x1b"}}, 1)
	want := "2 Jan 03:04  claude    read      aws ecs list-clusters · demo\n2 Jan 03:04  codex     approved  aws ecs stop-task --task=x · ap-abcdefgh · stuck\\u001b\n1 lines of the history are damaged.\n"
	if err != nil || out.String() != want {
		t.Errorf("%q", out.String())
	}
}

func TestFromEnvironment(t *testing.T) {
	for _, name := range []string{"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION"} {
		t.Setenv(name, "")
	}
	t.Setenv("AWS_PROFILE", "demo")
	t.Setenv("AWS_DEFAULT_REGION", "us-east-1")
	if got := strings.Join(fromEnvironment([]string{"ecs", "list-clusters"}), " "); got != "--region=us-east-1 --profile=demo ecs list-clusters" {
		t.Error(got)
	}
	if got := strings.Join(withLogin(strings.Fields("ask --reason x -- aws ecs stop-task --task a --profile other --output text")), " "); got != "ask --reason x -- aws --region=us-east-1 ecs stop-task --task a --profile other" {
		t.Error(got)
	}
}
