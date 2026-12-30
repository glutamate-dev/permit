package broker

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func history(t *testing.T, home string) string {
	t.Helper()
	dir, err := audit.Dir(home, false)
	if err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "session-*.jsonl"))
	var all bytes.Buffer
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		all.Write(data)
	}
	return all.String()
}

func TestRunDirect(t *testing.T) {
	const secret = "SYNTHETIC-hunter2-Zq81"
	home, ran := t.TempDir(), filepath.Join(t.TempDir(), "ran")
	cli := filepath.Join(t.TempDir(), "aws")
	script := "#!/bin/sh\necho \"$AWS_CLI_AUTO_PROMPT $*\" >> '" + ran + "'\ncase \"$*\" in *fail*) exit 254;; esac\n"
	if err := os.WriteFile(cli, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CLI_AUTO_PROMPT", "on")
	asked := 0
	run := func(line string, answer error) error {
		args := strings.Fields(line)
		c, _ := commands.Locate(args)
		return runDirect(home, "/work/demo", cli, c, args, func() error { asked++; return answer })
	}
	calls := func() int {
		data, _ := os.ReadFile(ran)
		return strings.Count(string(data), "\n")
	}
	declined := policy.Denied("not confirmed")
	if err := run("rds describe-db-instances --db-instance-identifier "+secret, nil); err != nil || asked != 0 || calls() != 1 {
		t.Fatal(err, asked, calls())
	}
	for i, line := range []string{"rds modify-db-instance --master-user-password " + secret, "s3 rm s3://" + secret, "iam attach-role-policy", "whoami"} {
		if err := run(line, declined); !errors.Is(err, policy.ErrDenied) || asked != i+1 || calls() != 1 {
			t.Fatal(line, err, asked, calls())
		}
	}
	if err := run("rds modify-db-instance --master-user-password "+secret, nil); err != nil || calls() != 2 {
		t.Fatal(err, calls())
	}
	var exit *exec.ExitError
	if err := run("ecs stop-task --task fail", nil); !errors.As(err, &exit) || exit.ExitCode() != 254 {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(ran); strings.Contains(string(data), "on ") || !strings.Contains(string(data), secret) {
		t.Error("unexpected environment or arguments")
	}
	log := history(t, home)
	if strings.Contains(log, secret) || strings.Contains(log, "whoami") {
		t.Error("arguments in history")
	}
	for text, want := range map[string]int{`"kind":"decision"`: 7, `"kind":"outcome"`: 3, `"status":"failed"`: 2, `"action":"unknown"`: 1, "aws.direct.access": 1} {
		if got := strings.Count(log, text); got != want {
			t.Errorf("%s: %d", text, got)
		}
	}
	// Without a record there is no change. Reading still works.
	dir, _ := audit.Dir(home, false)
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	before, questions := calls(), asked
	if err := run("ecs stop-task", nil); !errors.Is(err, audit.ErrHistory) || calls() != before || asked != questions {
		t.Error("changed without a record", err)
	}
	if err := run("rds describe-db-instances", nil); err != nil || calls() != before+1 {
		t.Error(err)
	}
}

// Outside a session an agent gets the same answers as inside one.
func TestAnswerFollowsAccess(t *testing.T) {
	home := t.TempDir()
	s := testfixture.Scope
	s.Preset, s.Cluster = aws.AllReads, "*"
	login := s
	login.Cluster, login.Preset, login.Deny = "", "", ""
	calls := 0
	c := &clients{ctx: context.Background(), home: home, aws: map[aws.Scope]AWS{login: {s, func(args ...string) ([]byte, error) {
		if args[0] != "sts" {
			calls++
			return []byte(`{"DBInstances":[{"DBInstanceIdentifier":"demo","MasterUserPassword":"SYNTHETIC-hunter2"}]}`), nil
		}
		return testfixture.Read(args...)
	}}}}
	ask := func(g access.Grants, line string) (string, error) {
		data, err := answer(c, g, "/work/demo", "claude", strings.Fields("aws "+line))
		return string(data), err
	}
	on := access.Grants{AWS: &s}
	if out, err := ask(on, "rds describe-db-instances"); err != nil || strings.Contains(out, "hunter2") || !strings.Contains(out, "demo") {
		t.Fatal(out, err)
	}
	for _, line := range []string{"rds delete-db-instance", "ssm get-parameter --name x", "s3api get-object", "whoami"} {
		if _, err := ask(on, line); !errors.Is(err, policy.ErrDenied) {
			t.Error(line, err)
		}
	}
	if _, err := ask(access.Grants{}, "rds describe-db-instances"); !errors.Is(err, policy.ErrDenied) || calls != 1 {
		t.Error(err, calls)
	}
	if log := history(t, home); strings.Contains(log, "hunter2") || strings.Count(log, `"kind":"decision"`) != 6 || strings.Count(log, `"kind":"start"`) != 2 {
		t.Error(log)
	}
}
