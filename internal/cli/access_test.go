package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestAccessCommand(t *testing.T) {
	t.Setenv("PERMIT_SESSION", "")
	home := testfixture.PhysicalDir(t)
	cwd := testfixture.SaveScope(t, home, testfixture.Scope)
	if err := settings.SaveKube(home, testfixture.Kube(home)); err != nil {
		t.Fatal(err)
	}
	run := func(line, input string, interactive bool) (string, error) {
		var out bytes.Buffer
		err := hostAccess(home, cwd, strings.Fields(line), strings.NewReader(input), &out, interactive)
		return out.String(), err
	}
	if out, err := run("", "", false); err != nil || !strings.Contains(out, "on   aws") || !strings.Contains(out, "off  kube ") {
		t.Fatal(err, out)
	}
	if out, err := run("on kube", "", false); err != nil || !strings.Contains(out, "web · dev · shop") {
		t.Fatal(err, out)
	}
	// Sensitive access needs a confirmation. Anything else changes nothing.
	for _, tc := range []struct {
		line, input string
		interactive bool
	}{{"on kube.logs", "y\n", false}, {"on kube.logs", "\n", true}, {"on kube.logs", "y", true}, {"on kube.logs", "no\n", true}} {
		if out, err := run(tc.line, tc.input, tc.interactive); err == nil || !strings.Contains(out, "secrets") {
			t.Fatal(tc, out)
		}
	}
	if out, _ := run("", "", false); !strings.Contains(out, "off  kube.logs") {
		t.Fatal(out)
	}
	if out, err := run("on kube.logs", "y\n", true); err != nil || !strings.Contains(out, "on   kube.logs") {
		t.Fatal(err, out)
	}
	if out, err := run("off kube aws.ecs.list-tasks", "", false); err != nil || !strings.Contains(out, "off  kube.logs") || !strings.Contains(out, "Off · aws.ecs.list-tasks") {
		t.Fatal(err, out)
	}
	if out, err := run("on changes.kube --yes --grant web", "", false); err != nil || !strings.Contains(out, "on   kube ") {
		t.Fatal(err, out)
	}
	for _, bad := range []string{"on", "off", "on --force kube", "off kube --yes", "reset kube", "enable kube", "on kube.secrets", "on kube --grant"} {
		if _, err := run(bad, "", false); policy.Code(err) != "usage" {
			t.Fatal(bad, err)
		}
	}
	out, err := run("--json", "", false)
	var rows []struct {
		ID string
		On bool
	}
	if err != nil || json.Unmarshal([]byte(out), &rows) != nil || len(rows) != len(settings.Capabilities) || strings.Contains(out, testfixture.Scope.Account) {
		t.Fatal(err, out)
	}
	// The combined rules follow the switches.
	var rules bytes.Buffer
	if err := hostRules(home, cwd, "", "", false, false, &rules); err != nil || !strings.Contains(rules.String(), "kube.deployment") || !strings.Contains(rules.String(), "kubectl · Scope") {
		t.Fatal(err, rules.String())
	}
	if out, err := run("reset", "", false); err != nil || !strings.Contains(out, "off  kube ") {
		t.Fatal(err, out)
	}
	t.Setenv("PERMIT_SESSION", t.TempDir())
	if err := Access([]string{"on", "kube"}, strings.NewReader(""), io.Discard); policy.Code(err) != "policy" {
		t.Fatal("agent changed access", err)
	}
}

func TestRetiredRunCommandsPointToAccess(t *testing.T) {
	t.Setenv("PERMIT_SESSION", "")
	args := []string{"run", "web", "codex"}
	for name, err := range map[string]error{
		"kube": KubeCommand(args, io.Discard), "git": GitCommand(args, io.Discard),
		"mysql":        DatabaseCommand(database.MySQL, args, strings.NewReader(""), io.Discard),
		"changes.kube": ChangesCommand(args, strings.NewReader(""), io.Discard),
	} {
		if policy.Code(err) != "usage" || !strings.Contains(err.Error(), "permit access on "+name) {
			t.Fatal(name, err)
		}
	}
}
