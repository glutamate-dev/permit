package cli

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/policy"
)

type terminal struct {
	io.Reader
	bytes.Buffer
}

func (t *terminal) Read(p []byte) (int, error) { return t.Reader.Read(p) }

func TestConfirmChange(t *testing.T) {
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	ask := func(line, input string) (string, error) {
		args := strings.Fields(line)
		c, _ := commands.Locate(args)
		tty := &terminal{Reader: strings.NewReader(input)}
		err := confirmChange(tty, c, args)
		return tty.String(), err
	}
	for _, tc := range []struct {
		line, input string
		ok          bool
	}{
		{"rds modify-db-instance", "y\n", true}, {"rds modify-db-instance", "Yes\n", true}, {"rds modify-db-instance", "\n", false},
		{"rds modify-db-instance", "y", false}, {"rds modify-db-instance", "", false}, {"rds modify-db-instance", "yes please\n", false},
		{"ecs stop-task", "Y\n", true}, {"whoami", "y\n", true}, {"whoami", "n\n", false},
		{"rds delete-db-instance", "y\n", false}, {"rds delete-db-instance", "delete-db-instance\n", true},
		{"s3 rm s3://demo", "rm\n", true}, {"iam attach-role-policy", "yes\n", false}, {"iam attach-role-policy", "attach-role-policy\n", true},
	} {
		if _, err := ask(tc.line, tc.input); (err == nil) != tc.ok || err != nil && policy.Code(err) != "policy" {
			t.Errorf("%s %q: %v", tc.line, tc.input, err)
		}
	}
	text, _ := ask("rds modify-db-instance --db-instance-identifier demo --master-user-password hunter2 --region eu-central-1 --profile ops --token=hunter2", "n\n")
	for _, want := range []string{"changes a lasting setting", "--db-instance-identifier demo", "--master-user-password [masked by Permit]", `profile "ops" · region "eu-central-1"`, "OpenTofu"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in %s", want, text)
		}
	}
	if strings.Contains(text, "hunter2") {
		t.Error("secret on screen", text)
	}
	// Control codes could hide the real target.
	c, _ := commands.Locate([]string{"s3", "rm"})
	tty := &terminal{Reader: strings.NewReader("")}
	confirmChange(tty, c, []string{"s3", "rm", "s3://demo\x1b[2K\rs3://harmless", strings.Repeat("a", 5000)})
	if out := tty.String(); strings.ContainsAny(out, "\x1b\r") || !strings.Contains(out, "more characters") {
		t.Errorf("%q", out[:200])
	}
}
