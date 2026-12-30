package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestAccessCommand(t *testing.T) {
	t.Setenv("PERMIT_SESSION", "")
	home := testfixture.PhysicalDir(t)
	s := testfixture.Scope
	s.RoleID, s.Cluster = "AROA12345678901234567", "*"
	cwd := testfixture.SaveScope(t, home, s)
	run := func(line, input string, interactive bool) (string, error) {
		var out bytes.Buffer
		err := hostAccess(home, cwd, strings.Fields(line), strings.NewReader(input), &out, interactive)
		return out.String(), err
	}
	if out, err := run("", "", false); err != nil || !strings.Contains(out, "on   aws") || !strings.Contains(out, "off  changes.ecs") {
		t.Fatal(err, out)
	}
	// Proposals need a confirmation. Anything else changes nothing.
	const proposals = "on changes.ecs --cluster demo"
	for _, tc := range []struct {
		line, input string
		interactive bool
	}{{proposals, "y\n", false}, {proposals, "\n", true}, {proposals, "y", true}, {proposals, "no\n", true}, {"on changes.ecs", "y\n", true}} {
		if out, err := run(tc.line, tc.input, tc.interactive); err == nil || !strings.Contains(out, "approval in a host terminal") {
			t.Fatal(tc, out)
		}
	}
	if out, _ := run("", "", false); !strings.Contains(out, "off  changes.ecs") {
		t.Fatal(out)
	}
	if out, err := run(proposals, "y\n", true); err != nil || !strings.Contains(out, "on   changes.ecs   Propose ECS changes · ECS demo") {
		t.Fatal(err, out)
	}
	if out, err := run("off aws", "", false); err != nil || !strings.Contains(out, "off  aws") || !strings.Contains(out, "off  changes.ecs") {
		t.Fatal(err, out)
	}
	if out, err := run(proposals+" --yes", "", false); err != nil || !strings.Contains(out, "on   aws") {
		t.Fatal(err, out)
	}
	if out, err := run("off aws.ecs.list-tasks", "", false); err != nil || !strings.Contains(out, "Off · aws.ecs.list-tasks") {
		t.Fatal(err, out)
	}
	for _, bad := range []string{"on", "off", "on --force aws", "off aws --yes", "off aws --cluster demo", "reset aws", "enable aws", "on aws.secrets", "on kube", "on aws --cluster"} {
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
	// The effective rules follow the switches.
	var rules bytes.Buffer
	if err := hostRules(home, cwd, false, false, &rules); err != nil || !strings.Contains(rules.String(), "changes.propose") || !strings.Contains(rules.String(), "ecs.rolling") {
		t.Fatal(err, rules.String())
	}
	if out, err := run("reset", "", false); err != nil || !strings.Contains(out, "off  changes.ecs") {
		t.Fatal(err, out)
	}
	t.Setenv("PERMIT_SESSION", t.TempDir())
	if err := Access([]string{"on", "changes.ecs"}, strings.NewReader(""), io.Discard); policy.Code(err) != "policy" {
		t.Fatal("agent changed access", err)
	}
}
