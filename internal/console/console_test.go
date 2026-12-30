package console

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func press(c *Console, keys string) {
	for _, r := range keys {
		key := tcell.KeyRune
		if r < 32 {
			key = tcell.Key(r)
		}
		c.key(tcell.NewEventKey(key, r, 0), 24)
	}
}

func render(t *testing.T, c *Console, w, h int) string {
	t.Helper()
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	screen.SetSize(w, h)
	c.draw(screen)
	var out strings.Builder
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			r, _, _, _ := screen.GetContent(x, y)
			out.WriteRune(r)
		}
		out.WriteByte('\n')
	}
	return out.String()
}

func TestConsoleFirstRun(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	c := New(home, cwd, aws.Scope{}, false)
	if c.page != setupPage || c.work != nil || c.journal != nil || !strings.Contains(render(t, c, 80, 24), "SETUP") {
		t.Fatal(c)
	}
	press(c, "\x1b")
	if !c.quit || c.Scope.Profile != "" {
		t.Fatal("cancellation should exit without a scope")
	}
	if _, err := settings.Checkout(home, cwd, nil); !errors.Is(err, settings.ErrNoSettings) {
		t.Fatal(err)
	}
}

func TestConsoleReadsAndDenials(t *testing.T) {
	c := New(t.TempDir(), t.TempDir(), testfixture.Scope, false)
	press(c, "/ecs service-status\r\r")
	if c.mode != ":" || c.text != "aws ecs service-status --cluster demo" || c.work != nil {
		t.Fatal(c)
	}
	press(c, "\r")
	if c.work == nil {
		t.Fatal("read did not start")
	}
	defer c.journal.Close(false)
	data, err := (broker.NewAWS(testfixture.Scope, testfixture.Read)).Tracked(strings.Fields("ecs service-status --cluster demo"), c.journal)
	c.finish(completion{data: data, err: err})
	for _, size := range [][2]int{{52, 16}, {80, 24}, {120, 30}} {
		text := render(t, c, size[0], size[1])
		if !strings.Contains(text, "LIVE") || !strings.Contains(text, "Response") {
			t.Fatal(text)
		}
	}
	if !strings.Contains(render(t, c, 80, 24), `"runningCount": 1`) {
		t.Fatal(c.lines)
	}
	press(c, "q:ecs update-service --service secret\r")
	if c.work != nil || !strings.Contains(c.notice, "Denied") {
		t.Fatal(c)
	}
	press(c, "\x1ba")
	log := render(t, c, 80, 24)
	if !strings.Contains(log, "denied") || !strings.Contains(log, "ecs service-status") || strings.Contains(log, "secret") {
		t.Fatal(log)
	}
	press(c, "qljj\r")
	if c.agent != "sh" {
		t.Fatal(c.agent)
	}
	if !strings.Contains(render(t, c, 30, 10), "Resize") {
		t.Fatal("missing resize help")
	}
}

func TestConsoleSetupReview(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	c := New(home, cwd, aws.Scope{}, true)
	press(c, "audit\r1234\reu-central-1\r*\r")
	if c.page != setupPage || c.notice == "" || c.work != nil {
		t.Fatal(c)
	}
	press(c, "\t\t\x15123456789012\r\r\r")
	if c.page != review || c.work != nil {
		t.Fatal(c)
	}
	if _, err := settings.Checkout(home, cwd, nil); !errors.Is(err, settings.ErrNoSettings) {
		t.Fatal(err)
	}
	press(c, "y")
	if c.work == nil {
		t.Fatal("no verification")
	}
	c.finish(completion{err: errors.New("mismatch")})
	if _, err := settings.Checkout(home, cwd, nil); !errors.Is(err, settings.ErrNoSettings) {
		t.Fatal("saved after verification failure")
	}
	press(c, "y")
	c.finish(completion{role: aws.Role{ID: "AROA12345678901234567", Name: "Audit"}})
	if c.page != confirm {
		t.Fatal(c.page)
	}
	if _, err := settings.Checkout(home, cwd, nil); !errors.Is(err, settings.ErrNoSettings) {
		t.Fatal("saved before confirmation")
	}
	press(c, "y")
	got, err := settings.Checkout(home, cwd, nil)
	if err != nil || got.RoleID != "AROA12345678901234567" || got.Account != "123456789012" || !c.quit || got.Cluster != "*" {
		t.Fatal(got, err)
	}
	if strings.Contains(render(t, c, 120, 24), got.Account) {
		t.Fatal("unmasked account in header")
	}
}

func TestConsoleScopeAndScreens(t *testing.T) {
	for _, cluster := range []string{"", "prod", "*"} {
		s := testfixture.Scope
		s.Cluster = cluster
		c := New("", "", s, false)
		keys := c.reads()
		if slices.Contains(keys, "ecs describe-services") != (cluster != "") || !slices.Contains(keys, "eks list-nodegroups") {
			t.Fatal(keys)
		}
		for _, page := range []string{browse, review, launch, history, setupPage, helpPage, chooseProfile} {
			c.page = page
			for _, size := range [][2]int{{52, 16}, {90, 22}, {160, 45}} {
				if !strings.Contains(render(t, c, size[0], size[1]), page) {
					t.Fatal(page, size)
				}
			}
		}
	}
}

func TestSetupWithFixtureCLI(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	cli := filepath.Join(home, "aws")
	script := `#!/bin/sh
set -eu
test -z "${AWS_ACCESS_KEY_ID-}${AWS_PROFILE-}${AWS_ENDPOINT_URL-}"
case "$*" in
 "--version") echo "aws-cli/2.0 fixture";;
 "configure list-profiles") printf 'bad profile\naudit\naudit\n';;
 "--profile audit --region eu-central-1 --no-cli-pager --no-paginate --output json --color off sts get-caller-identity")
 echo '{"Account":"123456789012","Arn":"arn:aws:sts::123456789012:assumed-role/ReadOnly/private","UserId":"AROA12345678901234567:private"}';;
 "--profile audit --region eu-central-1 --no-cli-pager --output json --color off eks list-clusters --max-items=1000")
 echo '{"clusters":["primary"],"NextToken":"more"}';;
 *) exit 11;;
esac
`
	if err := os.WriteFile(cli, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", home)
	t.Setenv("AWS_PROFILE", "hidden")
	t.Setenv("AWS_ENDPOINT_URL", "hidden")
	if _, err := broker.Profiles(context.Background(), home); err == nil {
		t.Fatal("untrusted path accepted")
	}
	old := session.AWSPaths
	defer func() { session.AWSPaths = old }()
	session.AWSPaths = []string{cli}
	c := New(home, cwd, aws.Scope{}, false)
	complete := func() {
		t.Helper()
		if c.work == nil {
			t.Fatal("missing operation", c.page)
		}
		r := c.work(context.Background())
		if r.err != nil {
			t.Fatal(r.err)
		}
		c.finish(r)
	}
	press(c, "\x10")
	complete()
	if c.page != chooseProfile || !slices.Equal(c.choices, []string{"audit"}) {
		t.Fatal(c.choices)
	}
	press(c, "\r123456789012\reu-central-1\r\r")
	if c.page != review {
		t.Fatal(c.page)
	}
	press(c, "y")
	complete()
	screen := render(t, c, 80, 24)
	if c.page != confirm || !strings.Contains(screen, "ReadOnly") || strings.Contains(screen, "private") {
		t.Fatal(screen)
	}
	press(c, "y")
	got, err := settings.Checkout(home, cwd, nil)
	if err != nil || got.RoleID != "AROA12345678901234567" {
		t.Fatal(got, err)
	}
	var checks bytes.Buffer
	if err := broker.Doctor(&checks, home, got); err != nil || !strings.Contains(checks.String(), "PASS  account matched") {
		t.Fatal(err, checks.String())
	}
	// A second checkout can use the same verified role with a single y.
	first := c
	other := t.TempDir()
	c = New(home, other, aws.Scope{}, true)
	if c.page != reuse || c.work != nil {
		t.Fatal(c)
	}
	press(c, "y")
	complete()
	if copied, err := settings.LaunchScope(home, other); err != nil || copied != got || !c.quit || c.Scope != got {
		t.Fatal(copied, err)
	}
	c = first
	press(c, "/eks list-clusters\r\r\r")
	complete()
	screen = render(t, c, 80, 24)
	if !strings.Contains(screen, "primary") || !strings.Contains(screen, "Partial result") || strings.Contains(screen, "hidden") {
		t.Fatal(screen)
	}
	if err := c.journal.Close(false); err != nil {
		t.Fatal(err)
	}
	r := testfixture.Sessions(t, home)
	if len(r.Sessions) != 1 || r.Sessions[0].Partial != 1 || r.Sessions[0].Reads != 1 || r.Sessions[0].Agent != "console" {
		t.Fatal(r)
	}
}

func TestCommandEditing(t *testing.T) {
	c := New(t.TempDir(), t.TempDir(), testfixture.Scope, false)
	press(c, ":ecs list-clustes")
	c.key(tcell.NewEventKey(tcell.KeyLeft, 0, 0), 24)
	press(c, "r")
	if c.text != "aws ecs list-clusters" {
		t.Fatal(c.text)
	}
	press(c, "\r")
	if c.work == nil {
		t.Fatal(c.notice)
	}
	c.journal.Close(false)
}

func TestReadExamples(t *testing.T) {
	c := New("", "", testfixture.Scope, false)
	for key, want := range map[string]string{
		"ecs describe-services": "aws ecs describe-services --cluster demo --services ", "ecs describe-clusters": "aws ecs describe-clusters --clusters demo",
		"ecs service-status": "aws ecs service-status --cluster demo", "iam list-roles": "aws iam list-roles", "dynamodb describe-table": "aws dynamodb describe-table --table-name ",
	} {
		if got := c.example(key); got != want {
			t.Errorf("%q", got)
		}
	}
	if got := readOptions("ecs describe-services"); !slices.Equal(got, []string{"[--cluster VALUE]", "--services VALUE ...", "[--include VALUE ...]"}) {
		t.Errorf("%q", got)
	}
	c.Scope.Cluster = "*"
	if got := c.example("ecs service-status"); got != "aws ecs service-status" {
		t.Error(got)
	}
}

func TestResponseNotice(t *testing.T) {
	for data, want := range map[string]string{
		`{"_permitMasked":["Vpcs.State"]}`:                         "masked",
		`{"_permitTruncated":true}`:                                "continuation",
		`{"_permitMasked":["Vpcs.State"],"_permitTruncated":true}`: "Partial result · secrets masked",
		`{"Vpcs":[]}`: "",
	} {
		c := New("", "", testfixture.Scope, false)
		c.finish(completion{data: []byte(data)})
		if want == "" && c.notice != "" || !strings.Contains(c.notice, want) || len([]rune(c.notice)) > 52 {
			t.Fatal(data, c.notice)
		}
	}
}
