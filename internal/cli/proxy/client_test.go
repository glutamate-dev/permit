package proxy_test

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/cli/proxy"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestAgentShimAndScopedHelp(t *testing.T) {
	home := t.TempDir()
	dir := t.TempDir()
	t.Setenv("PATH", home)
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("AMAZON_SECRET_ACCESS_KEY", "hidden")
	t.Setenv("PERMIT_MODE", "hidden")
	t.Setenv("PERMIT_ECS_CLUSTER", "hidden")
	for _, name := range []string{"codex", "claude", "sh"} {
		if err := os.WriteFile(filepath.Join(home, name), []byte("fixture"), 0700); err != nil {
			t.Fatal(err)
		}
		cmd, err := session.Build(name, nil, dir, home, t.TempDir(), session.Options{Cluster: testfixture.Scope.Cluster})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(cmd.Env, " "), "hidden") || !slices.Contains(cmd.Env, "PATH="+dir+":"+home) || !slices.Contains(cmd.Env, "PERMIT_SESSION="+dir) || !slices.Contains(cmd.Env, "PERMIT_MODE=live") {
			t.Fatal("incorrect session environment", name)
		}
		if name != "sh" && !strings.Contains(strings.Join(cmd.Args, " "), dir+"/aws") {
			t.Fatal("missing explicit AWS shim", name)
		}
	}
	t.Setenv("PERMIT_SESSION", dir)
	t.Setenv("PERMIT_MODE", "live")
	t.Setenv("PERMIT_ECS_CLUSTER", "demo")
	var out bytes.Buffer
	if err := proxy.Client(dir, []string{"help"}, &out); err != nil || !strings.Contains(out.String(), "ecs service-status") || !strings.Contains(out.String(), "ec2") || !strings.Contains(out.String(), "--max-items") {
		t.Fatal(out.String(), err)
	}
	t.Setenv("PERMIT_ECS_CLUSTER", "")
	out.Reset()
	if err := proxy.Client(dir, []string{"ecs", "help"}, &out); err != nil || strings.Contains(out.String(), "--cluster") || !strings.Contains(out.String(), "list-clusters") {
		t.Fatal(err, out.String())
	}
	out.Reset()
	if err := proxy.Client(dir, []string{"eks", "describe-cluster", "help"}, &out); err != nil || !strings.Contains(out.String(), "cluster.status") {
		t.Fatal(err, out.String())
	}
}
