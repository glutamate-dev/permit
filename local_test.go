package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSettingsBoundToCheckout(t *testing.T) {
	home, repo, other := t.TempDir(), t.TempDir(), t.TempDir()
	if _, err := settings(home, repo, nil); err == nil {
		t.Fatal("unexpected default")
	}
	if got, err := settings(home, repo, &testScope); err != nil || got != testScope {
		t.Fatal(got, err)
	}
	if got, err := settings(home, repo, nil); err != nil || got != testScope {
		t.Fatal(got, err)
	}
	if _, err := settings(home, other, nil); err == nil {
		t.Fatal("settings leaked to sibling")
	}
	dir := settingsDir(home)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatal(entries, err)
	}
	file := filepath.Join(dir, entries[0].Name())
	if err = os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = settings(home, repo, nil); err == nil {
		t.Fatal("nonprivate file accepted")
	}
	bad := testScope
	bad.Profile = "invalid profile"
	if _, err = settings(home, repo, &bad); err == nil {
		t.Fatal("invalid save")
	}
}

func TestAgentEnvironment(t *testing.T) {
	home := t.TempDir()
	t.Setenv("AWS_SECRET_ACCESS_KEY", "hidden")
	t.Setenv("AWS_PROFILE", "hidden")
	t.Setenv("AWS_ENDPOINT_URL", "hidden")
	t.Setenv("BOTO_CONFIG", "hidden")
	t.Setenv("PATH", home)
	for _, agent := range []string{"claude", "codex", "sh"} {
		if err := os.WriteFile(filepath.Join(home, agent), []byte("fixture"), 0700); err != nil {
			t.Fatal(err)
		}
		cmd, err := sessionCommand(agent, "check counts", "/private/tmp/permit-test", home, "demo", true)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(cmd.Env, " "), "hidden") || !slices.Contains(cmd.Env, "AWS_SHARED_CREDENTIALS_FILE=/dev/null") || !slices.Contains(cmd.Env, "AWS_EC2_METADATA_DISABLED=true") {
			t.Fatal("inherited AWS settings")
		}
		argv := strings.Join(cmd.Args, " ")
		if !strings.Contains(argv, filepath.Join(home, ".aws")) || !strings.Contains(argv, settingsDir(home)) || agent == "codex" && !strings.Contains(argv, "/private/tmp/permit-test/permit aws help") || agent == "claude" && (!strings.Contains(argv, "--mcp-config") || strings.Contains(argv, "/permit aws") || strings.Contains(argv, "--allowedTools")) {
			t.Fatal(argv)
		}
	}
}

func TestHostReader(t *testing.T) {
	home := t.TempDir()
	t.Setenv("AWS_ACCESS_KEY_ID", "hidden")
	t.Setenv("AWS_ENDPOINT_URL", "hidden")
	t.Setenv("PYTHONPATH", "hidden")
	t.Setenv("HTTPS_PROXY", "hidden")
	path := filepath.Join(home, "fixture")
	script := `#!/bin/sh
set -eu
test "$HOME" = "$(pwd -P)" || test "$HOME" = "$(pwd)"
test -z "${AWS_ACCESS_KEY_ID-}${AWS_ENDPOINT_URL-}${PYTHONPATH-}${HTTPS_PROXY-}"
test "$AWS_IGNORE_CONFIGURED_ENDPOINT_URLS" = true
test "$AWS_EC2_METADATA_DISABLED" = true
test "$AWS_CLI_AUTO_PROMPT" = off
case "$*" in
 "--profile test --region eu-central-1 --no-cli-pager --no-paginate --output json --color off sts get-caller-identity") echo '{"Account":"000000000000"}';;
 "--profile test --region eu-central-1 --no-cli-pager --output json --color off ecs list-services --cluster demo --page-size 100 --max-items 100") echo '{"serviceArns":[],"nextToken":"hidden"}';;
 *) echo "hidden" >&2; exit 1;;
esac
`
	if err := os.WriteFile(path, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	home, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	b := broker{testScope, testScope.hostReader(context.Background(), home, path)}
	out, err := b.execute(strings.Fields("ecs list-services --cluster demo"))
	if err != nil || strings.Contains(string(out), "hidden") || !strings.Contains(string(out), "_permitTruncated") {
		t.Fatal(string(out), err)
	}
	if out, err = b.execute(strings.Fields("ec2 describe-instances")); err == nil || out != nil || strings.Contains(err.Error(), "hidden") {
		t.Fatal("CLI error leaked")
	}
	var w limitedOutput
	if _, err = io.Copy(&w, bytes.NewReader(make([]byte, maxOutput+1))); err == nil {
		t.Fatal("unbounded output")
	}
}

func TestSessionTransport(t *testing.T) {
	path := t.TempDir()
	dir, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	var log bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := broker{testScope, demoRead}
	done := make(chan struct{})
	go func() { defer close(done); b.serve(ctx, dir, &log) }()
	var wg sync.WaitGroup
	for _, line := range []string{"sts get-caller-identity", "ecs list-clusters", "ecs list-services --cluster demo", "ecs describe-services --cluster demo --services api", "secret operation"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var out bytes.Buffer
			err := client(path, strings.Fields(line), &out)
			if line == "secret operation" {
				if err == nil || out.Len() != 0 {
					t.Error("allowed unknown")
				}
			} else if err != nil || !json.Valid(out.Bytes()) {
				t.Error(line, err, out.String())
			}
		}()
	}
	wg.Wait()
	cancel()
	<-done
	if strings.Contains(log.String(), "secret") || strings.Contains(log.String(), "demo") {
		t.Error(log.String())
	}
	files, err := os.ReadDir(path)
	if err != nil || len(files) != 0 {
		t.Fatal("leftover session data", files, err)
	}
	if err = client("", []string{"sts", "get-caller-identity"}, io.Discard); !errors.Is(err, unavailable) {
		t.Error("unexpected fallback")
	}
}

func TestMalformedAndStaleRequests(t *testing.T) {
	path := t.TempDir()
	dir, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	b := broker{testScope, func(...string) ([]byte, error) { t.Fatal("called host"); return nil, nil }}
	stale, _ := json.Marshal(request{strings.Fields("ecs list-clusters"), time.Now().Add(-time.Hour)})
	for _, input := range [][]byte{stale, []byte("{"), make([]byte, 8193)} {
		name := "request-1.json"
		file := filepath.Join(path, name)
		if err = os.WriteFile(file, input, 0600); err != nil {
			t.Fatal(err)
		}
		b.process(dir, name, io.Discard)
		data, err := os.ReadFile(file + ".reply")
		if err != nil || !strings.Contains(string(data), "expired") {
			t.Fatal(err, string(data))
		}
		if err = os.Remove(file + ".reply"); err != nil {
			t.Fatal(err)
		}
	}
}
