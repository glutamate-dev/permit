package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
)

func press(c *console, keys string) {
	for _, r := range keys {
		key := tcell.KeyRune
		if r < 32 {
			key = tcell.Key(r)
		}
		c.key(tcell.NewEventKey(key, r, 0), 24)
	}
}

func render(t *testing.T, c *console, w, h int) string {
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
	c := newConsole(home, cwd, scope{}, false)
	if c.page != setupPage || c.work != nil || c.journal != nil || !strings.Contains(render(t, c, 80, 24), "SETUP") {
		t.Fatal(c)
	}
	press(c, "\x1b")
	if !c.quit || c.scope.Profile != "" {
		t.Fatal("cancellation should exit without a scope")
	}
	if _, err := settings(home, cwd, nil); !errors.Is(err, errNoSettings) {
		t.Fatal(err)
	}
}

func TestConsoleReadsAndDenials(t *testing.T) {
	c := newConsole(t.TempDir(), t.TempDir(), testScope, false)
	press(c, "/ecs service-status\r\r")
	if c.mode != ":" || c.text != "aws ecs service-status --cluster demo" || c.work != nil {
		t.Fatal(c)
	}
	press(c, "\r")
	if c.work == nil {
		t.Fatal("read did not start")
	}
	defer c.journal.close(false)
	data, err := (broker{testScope, fixtureRead}).tracked(strings.Fields("ecs service-status --cluster demo"), c.journal)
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
	c := newConsole(home, cwd, scope{}, true)
	press(c, "audit\r1234\reu-central-1\r*\r")
	if c.page != setupPage || c.notice == "" || c.work != nil {
		t.Fatal(c)
	}
	press(c, "\t\t\x15123456789012\r\r\r")
	if c.page != review || c.work != nil {
		t.Fatal(c)
	}
	if _, err := settings(home, cwd, nil); !errors.Is(err, errNoSettings) {
		t.Fatal(err)
	}
	press(c, "y")
	if c.work == nil {
		t.Fatal("no verification")
	}
	c.finish(completion{err: errors.New("mismatch")})
	if _, err := settings(home, cwd, nil); !errors.Is(err, errNoSettings) {
		t.Fatal("saved after verification failure")
	}
	press(c, "y")
	c.finish(completion{role: verifiedRole{"AROA12345678901234567", "Audit"}})
	if c.page != confirm {
		t.Fatal(c.page)
	}
	if _, err := settings(home, cwd, nil); !errors.Is(err, errNoSettings) {
		t.Fatal("saved before confirmation")
	}
	press(c, "y")
	got, err := settings(home, cwd, nil)
	if err != nil || got.RoleID != "AROA12345678901234567" || got.Account != "123456789012" || !c.quit || got.Cluster != "*" {
		t.Fatal(got, err)
	}
	if strings.Contains(render(t, c, 120, 24), got.Account) {
		t.Fatal("unmasked account in header")
	}
}

func TestConsoleScopeAndScreens(t *testing.T) {
	for _, cluster := range []string{"", "prod", "*"} {
		s := testScope
		s.Cluster = cluster
		c := newConsole("", "", s, false)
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

func TestRemovedModes(t *testing.T) {
	// Old invocations must fail before any host CLI, container or UI starts.
	t.Setenv("PATH", t.TempDir())
	for line, want := range map[string]string{
		"inspect --demo ecs list-clusters": consoleUsage,
		"doctor --demo":                    consoleUsage,
		"console --demo":                   consoleUsage,
		"status --demo":                    statusUsage,
		"local --demo sh":                  localUsage,
		"local --demo codex --version":     localUsage,
		"shell-init --local --demo":        "usage: permit shell-init --local",
		"run sh":                           containerUsage,
		"run --online codex":               containerUsage,
		"shell-init":                       containerUsage,
		"shell-init --online":              containerUsage,
	} {
		if err := run(strings.Fields(line)); err == nil || err.Error() != want {
			t.Errorf("%s: %v", line, err)
		}
	}
	if strings.Contains(usage, "--demo") || strings.Contains(statusUsage, "--demo") {
		t.Fatal("obsolete option in help")
	}
}

func TestPolicyTemplate(t *testing.T) {
	var buf bytes.Buffer
	if writePolicy(&buf, "*") == nil || buf.Len() > 0 {
		t.Fatal("accepted wildcard region")
	}
	if err := writePolicy(&buf, testScope.Region); err != nil {
		t.Fatal(err)
	}
	var policy struct {
		Statement []struct {
			Action    []string
			Condition map[string]map[string]string
			Effect    string
		}
	}
	if err := json.Unmarshal(buf.Bytes(), &policy); err != nil || len(policy.Statement) != 2 {
		t.Fatal(err)
	}
	if policy.Statement[0].Condition["StringEquals"]["aws:RequestedRegion"] != testScope.Region || policy.Statement[1].Condition != nil {
		t.Fatal(policy)
	}
	seen := map[string]bool{}
	for _, st := range policy.Statement {
		if st.Effect != "Allow" {
			t.Fatal(st)
		}
		for _, action := range st.Action {
			_, name, _ := strings.Cut(action, ":")
			if seen[action] || strings.Contains(action, "*") || !(strings.HasPrefix(name, "List") || strings.HasPrefix(name, "Describe") || action == "lambda:GetFunctionConfiguration") {
				t.Fatal(action)
			}
			seen[action] = true
		}
	}
	for k, op := range operations {
		if k != "sts get-caller-identity" && !seen[op.iam] {
			t.Fatal(k)
		}
	}
	if len(seen) != 70 || !seen["s3:ListAllMyBuckets"] || !seen["elasticfilesystem:DescribeFileSystems"] {
		t.Fatal(seen)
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
 "--profile audit --region eu-central-1 --no-cli-pager --no-paginate --output json --color off eks list-clusters")
 echo '{"clusters":["primary"],"nextToken":"hidden"}';;
 *) exit 11;;
esac
`
	if err := os.WriteFile(cli, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", home)
	t.Setenv("AWS_PROFILE", "hidden")
	t.Setenv("AWS_ENDPOINT_URL", "hidden")
	if _, err := trustedCLI(); err == nil {
		t.Fatal("untrusted path accepted")
	}
	old := trustedAWSPaths
	defer func() { trustedAWSPaths = old }()
	trustedAWSPaths = []string{cli}
	c := newConsole(home, cwd, scope{}, false)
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
	got, err := settings(home, cwd, nil)
	if err != nil || got.RoleID != "AROA12345678901234567" {
		t.Fatal(got, err)
	}
	var checks bytes.Buffer
	if err := doctor(&checks, home, got); err != nil || !strings.Contains(checks.String(), "PASS  account matched") {
		t.Fatal(err, checks.String())
	}
	// A second checkout can use the same verified role with a single y.
	first := c
	other := t.TempDir()
	c = newConsole(home, other, scope{}, true)
	if c.page != reuse || c.work != nil {
		t.Fatal(c)
	}
	press(c, "y")
	complete()
	if copied, err := launchScope(home, other); err != nil || copied != got || !c.quit || c.scope != got {
		t.Fatal(copied, err)
	}
	c = first
	press(c, "/eks clusters\r\r\r")
	complete()
	screen = render(t, c, 80, 24)
	if !strings.Contains(screen, "primary") || !strings.Contains(screen, "Partial result") || strings.Contains(screen, "hidden") {
		t.Fatal(screen)
	}
	if err := c.journal.close(false); err != nil {
		t.Fatal(err)
	}
	r := readSessions(t, home)
	if len(r.Sessions) != 1 || r.Sessions[0].Partial != 1 || r.Sessions[0].Reads != 1 || r.Sessions[0].Agent != "console" {
		t.Fatal(r)
	}
}

func TestCommandEditing(t *testing.T) {
	c := newConsole(t.TempDir(), t.TempDir(), testScope, false)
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
	c.journal.close(false)
}

func TestOmissionNotice(t *testing.T) {
	for data, want := range map[string]string{
		`{"_permitOmitted":["Vpcs.State"]}`:                         "withheld",
		`{"_permitTruncated":true}`:                                 "continuation",
		`{"_permitOmitted":["Vpcs.State"],"_permitTruncated":true}`: "Partial result · values withheld",
		`{"Vpcs":[]}`: "",
	} {
		c := newConsole("", "", testScope, false)
		c.finish(completion{data: []byte(data)})
		if want == "" && c.notice != "" || !strings.Contains(c.notice, want) || len([]rune(c.notice)) > 52 {
			t.Fatal(data, c.notice)
		}
	}
}
