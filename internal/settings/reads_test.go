package settings_test

import (
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestSwitchOnAllReads(t *testing.T) {
	home := t.TempDir()
	s := testfixture.Scope
	s.Preset, s.Cluster = aws.Diagnostics, "*"
	cwd := testfixture.SaveScope(t, home, s)
	allowed := func(line string) bool {
		t.Helper()
		return settings.LoadAccess(home, cwd).Compile(strings.Fields("aws "+line), "session").Decision.Effect == policy.Allow
	}
	if err := settings.SwitchOn(home, cwd, []string{"aws"}, ""); err != nil {
		t.Fatal(err)
	}
	if err := settings.SwitchOff(home, cwd, []string{"aws.ecs.list-tasks"}); err != nil {
		t.Fatal(err)
	}
	if allowed("rds describe-db-snapshots") || allowed("ecs list-tasks") || !allowed("ecs list-clusters") {
		t.Fatal("unexpected start")
	}
	if err := settings.SwitchOn(home, cwd, []string{aws.ReadsID}, ""); err != nil {
		t.Fatal(err)
	}
	if saved, err := settings.LaunchScope(home, cwd); err != nil || saved.Preset != aws.AllReads {
		t.Fatal(saved, err)
	}
	// An earlier exclusion survives the wider preset.
	if !allowed("rds describe-db-snapshots") || !allowed("iam list-roles") || allowed("ecs list-tasks") || allowed("rds delete-db-instance") {
		t.Fatal("unexpected access")
	}
	if err := settings.SwitchOff(home, cwd, []string{aws.ReadsID}); err != nil {
		t.Fatal(err)
	}
	if allowed("rds describe-db-snapshots") || !allowed("ecs list-clusters") {
		t.Fatal("still on")
	}
}

// A project file can ask for every read. Only the host can approve it.
func TestProjectCannotWidenToAllReads(t *testing.T) {
	approved := testfixture.Scope
	asked := settings.Project{Preset: aws.AllReads, Cluster: approved.Cluster}.Apply(approved)
	if asked.Preset != aws.AllReads || asked.Within(approved) || !approved.Within(asked) {
		t.Fatal(asked)
	}
}
