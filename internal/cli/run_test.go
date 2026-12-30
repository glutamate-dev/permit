package cli

import (
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/session"
)

func TestRemovedModes(t *testing.T) {
	// Old invocations must fail before any host CLI, container or UI starts.
	t.Setenv("PATH", t.TempDir())
	for line, want := range map[string]string{
		"inspect --demo ecs list-clusters": ConsoleUsage,
		"doctor --demo":                    ConsoleUsage,
		"console --demo":                   ConsoleUsage,
		"status --demo":                    audit.StatusUsage,
		"local --demo sh":                  session.Usage,
		"local --demo codex --version":     session.Usage,
		"shell-init --local --demo":        "usage: permit shell-init --local|--aws",
		"run sh":                           Usage,
		"kubectl get pods":                 Usage,
		"git push origin main":             Usage,
		"redshift query":                   Usage,
		"mysql query":                      Usage,
		"observe":                          Usage,
		"run --online codex":               Usage,
		"_inside sh":                       Usage,
		"shell-init":                       "usage: permit shell-init --local|--aws",
		"shell-init --online":              "usage: permit shell-init --local|--aws",
	} {
		if err := Run(strings.Fields(line)); err == nil || err.Error() != want {
			t.Errorf("%s: %v", line, err)
		}
	}
	if strings.Contains(Usage, "--demo") || strings.Contains(audit.StatusUsage, "--demo") {
		t.Fatal("obsolete option in help")
	}
}
