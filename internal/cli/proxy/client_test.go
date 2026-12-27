package proxy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/glutamate-dev/permit/internal/cli/proxy"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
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
		cmd, err := session.Build(name, nil, dir, home, t.TempDir(), session.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(cmd.Env, " "), "hidden") || !slices.Contains(cmd.Env, "PATH="+dir+":"+home) || !slices.Contains(cmd.Env, "PERMIT_SESSION="+dir) || strings.Contains(strings.Join(cmd.Env, " "), "PERMIT_MODE") {
			t.Fatal("incorrect session environment", name)
		}
		if name != "sh" && !strings.Contains(strings.Join(cmd.Args, " "), dir+"/aws") {
			t.Fatal("missing explicit AWS shim", name)
		}
	}
	// Help follows the rules in force, not the environment.
	t.Setenv("PERMIT_SESSION", dir)
	scope := testfixture.Scope
	rules := scope.Rules("session")
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var mu sync.Mutex
	go func() {
		defer close(done)
		ipc.Handler(func(args []string) ipc.Reply {
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(args, []string{"rules"}) {
				t.Error("unexpected request", args)
			}
			data, _ := json.Marshal(rules)
			return ipc.Reply{Data: data}
		}).Serve(ctx, root)
	}()
	defer func() { cancel(); <-done }()
	var out bytes.Buffer
	if err := proxy.Client(dir, []string{"help"}, &out); err != nil || !strings.Contains(out.String(), "ecs service-status") || !strings.Contains(out.String(), "ec2") || !strings.Contains(out.String(), "--max-items") {
		t.Fatal(out.String(), err)
	}
	mu.Lock()
	scope.Cluster = ""
	rules = scope.Rules("session")
	mu.Unlock()
	out.Reset()
	if err := proxy.Client(dir, []string{"ecs", "help"}, &out); err != nil || strings.Contains(out.String(), "--cluster") || !strings.Contains(out.String(), "list-clusters") {
		t.Fatal(err, out.String())
	}
	out.Reset()
	if err := proxy.Client(dir, []string{"eks", "describe-cluster", "help"}, &out); err != nil || !strings.Contains(out.String(), "cluster.status") {
		t.Fatal(err, out.String())
	}
	mu.Lock()
	rules = policy.Effective(policy.Scope{Source: "session"})
	mu.Unlock()
	if err := proxy.Client(dir, []string{"help"}, &out); policy.Code(err) != "policy" {
		t.Fatal(err)
	}
}
