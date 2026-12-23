package session_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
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
		cmd, err := session.Build(agent, []string{"--", "check counts"}, "/private/tmp/permit-test", home, t.TempDir(), session.Options{Cluster: testfixture.Scope.Cluster})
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

func TestRedshiftLaunch(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PGPASSWORD", "secret")
	t.Setenv("DATABASE_URL", "secret")
	t.Setenv("REDSHIFT_PASS", "secret")
	t.Setenv("PATH", home)
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	for _, agent := range []string{"codex", "sh"} {
		cmd, err := session.Build(agent, nil, "/private/tmp/permit-test", home, t.TempDir(), session.Options{Database: database.Redshift})
		if err != nil {
			t.Fatal(err)
		}
		args, _ := json.Marshal(cmd.Args)
		if !bytes.Contains(args, []byte(".pgpass")) || agent == "codex" && !bytes.Contains(args, []byte("permit redshift scope")) || !slices.Contains(cmd.Env, "PERMIT_MODE=redshift") {
			t.Fatal(cmd.Args)
		}
		for _, v := range cmd.Env {
			if strings.HasSuffix(v, "=secret") {
				t.Fatal("secret passed to launcher")
			}
		}
	}
}
