package session_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
)

func TestAgentEnvironment(t *testing.T) {
	home := t.TempDir()
	t.Setenv("AWS_SECRET_ACCESS_KEY", "hidden")
	t.Setenv("AWS_PROFILE", "hidden")
	t.Setenv("AWS_ENDPOINT_URL", "hidden")
	t.Setenv("BOTO_CONFIG", "hidden")
	t.Setenv("PATH", home)
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	for _, agent := range []string{"claude", "codex", "sh"} {
		if err := os.WriteFile(filepath.Join(home, agent), []byte("fixture"), 0700); err != nil {
			t.Fatal(err)
		}
		cmd, err := session.Build(agent, []string{"--", "check counts"}, "/private/tmp/permit-test", home, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(cmd.Env, " "), "hidden") || !slices.Contains(cmd.Env, "AWS_SHARED_CREDENTIALS_FILE=/dev/null") || !slices.Contains(cmd.Env, "AWS_EC2_METADATA_DISABLED=true") {
			t.Fatal("inherited AWS settings")
		}
		argv := strings.Join(cmd.Args, " ")
		if !strings.Contains(argv, filepath.Join(home, ".aws")) || !strings.Contains(argv, settings.Dir(home)) || agent != "sh" && (!strings.Contains(argv, "/private/tmp/permit-test/aws") || strings.Contains(argv, "--mcp-config") || strings.Contains(argv, "--allowedTools")) {
			t.Fatal(argv)
		}
	}
}

// Permit replaces AWS access only. Other tools keep their credentials.
func TestOtherCredentialsPassThrough(t *testing.T) {
	home := t.TempDir()
	t.Setenv("GH_TOKEN", "kept")
	t.Setenv("KUBECONFIG", "/kept/config")
	t.Setenv("PERMIT_MODE", "forged")
	t.Setenv("PATH", home)
	t.Setenv("TMPDIR", t.TempDir())
	cmd, err := session.Build("sh", nil, "/private/tmp/permit-test", home, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(cmd.Env, "GH_TOKEN=kept") || !slices.Contains(cmd.Env, "KUBECONFIG=/kept/config") || slices.Contains(cmd.Env, "PERMIT_MODE=forged") {
		t.Fatal("unexpected session environment")
	}
}

// Git runs programs named in these files outside the sandbox later.
func TestGitControlsStayReadOnly(t *testing.T) {
	home, workspace := t.TempDir(), t.TempDir()
	t.Setenv("PATH", home)
	t.Setenv("TMPDIR", t.TempDir())
	if err := os.WriteFile(filepath.Join(home, "codex"), []byte("fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(workspace, ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, agent := range []string{"codex", "sh"} {
		cmd, err := session.Build(agent, nil, "/private/tmp/permit-test", home, workspace)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"hooks", "config"} {
			if !strings.Contains(strings.Join(cmd.Args, " "), filepath.Join(workspace, ".git", name)) {
				t.Fatal(agent, name)
			}
		}
	}
}
