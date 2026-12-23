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
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	for _, agent := range []string{"claude", "codex", "sh"} {
		if err := os.WriteFile(filepath.Join(home, agent), []byte("fixture"), 0700); err != nil {
			t.Fatal(err)
		}
		cmd, err := buildSession(agent, []string{"--", "check counts"}, "/private/tmp/permit-test", home, t.TempDir(), sessionOptions{cluster: testScope.Cluster})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(cmd.Env, " "), "hidden") || !slices.Contains(cmd.Env, "AWS_SHARED_CREDENTIALS_FILE=/dev/null") || !slices.Contains(cmd.Env, "AWS_EC2_METADATA_DISABLED=true") {
			t.Fatal("inherited AWS settings")
		}
		argv := strings.Join(cmd.Args, " ")
		if !strings.Contains(argv, filepath.Join(home, ".aws")) || !strings.Contains(argv, settingsDir(home)) || agent != "sh" && (!strings.Contains(argv, "/private/tmp/permit-test/aws") || strings.Contains(argv, "--mcp-config") || strings.Contains(argv, "--allowedTools")) {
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
 "--profile test --region eu-central-1 --no-cli-pager --output json --color off eks list-clusters --max-items 200") echo '{"clusters":["primary"],"NextToken":"hidden"}';;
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
	if out, err = b.execute(strings.Fields("eks list-clusters --max-items 200")); err != nil || !strings.Contains(string(out), "primary") || strings.Contains(string(out), "hidden") {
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
	b := broker{testScope, fixtureRead}
	done := make(chan struct{})
	go func() { defer close(done); requestHandler(b.tracked).serve(ctx, dir, &log, nil) }()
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
		requestHandler(b.tracked).process(dir, name, io.Discard, nil)
		data, err := os.ReadFile(file + ".reply")
		if err != nil || !strings.Contains(string(data), "expired") {
			t.Fatal(err, string(data))
		}
		if err = os.Remove(file + ".reply"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBrokerRecoversAfterHostLogin(t *testing.T) {
	expired := errors.New("expired login")
	signedIn := false
	b := broker{testScope, func(args ...string) ([]byte, error) {
		if !signedIn {
			if args[0] != "sts" {
				t.Fatal("service call before sign-in", args)
			}
			return nil, expired
		}
		return fixtureRead(args...)
	}}
	read := []string{"ecs", "list-clusters"}
	if data, err := b.execute(read); !errors.Is(err, expired) || data != nil {
		t.Fatal(string(data), err)
	}
	signedIn = true
	if data, err := b.execute(read); err != nil || len(data) == 0 {
		t.Fatal(string(data), err)
	}
}

func TestRolePinChecksEveryRead(t *testing.T) {
	s := testScope
	s.RoleID = "AROA12345678901234567"
	id := identity{Account: s.Account, Arn: "arn:aws:sts::" + s.Account + ":assumed-role/Diagnostics/session1", UserId: s.RoleID + ":session1"}
	calls := 0
	b := broker{s, func(args ...string) ([]byte, error) {
		if args[0] == "sts" {
			return json.Marshal(id)
		}
		calls++
		return fixtureRead(args...)
	}}
	check := func(want bool) {
		t.Helper()
		before := calls
		result, err := b.execute([]string{"ecs", "list-clusters"})
		if want && (err != nil || calls != before+1) || !want && (err == nil || calls != before || result != nil) {
			t.Fatalf("calls=%d result=%s error=%v", calls, result, err)
		}
	}
	check(true)
	id.UserId = s.RoleID + ":session2"
	id.Arn = strings.ReplaceAll(id.Arn, "session1", "session2")
	check(true)
	data, err := b.execute([]string{"sts", "get-caller-identity"})
	if err != nil || string(data) != `{"Account":"000000000000"}` {
		t.Fatal(string(data), err)
	}
	id.UserId = "AROA12345678901234568:session2"
	check(false)
	id.UserId = s.RoleID + ":different"
	check(false)
	id.UserId = s.RoleID + ":session2"
	id.Arn = "arn:aws:iam::" + s.Account + ":user/alice"
	check(false)
	id.Arn = ""
	id.UserId = ""
	check(false)
	b.RoleID = ""
	check(true)
}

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
		cmd, err := buildSession(name, nil, dir, home, t.TempDir(), sessionOptions{cluster: testScope.Cluster})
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
	if err := client(dir, []string{"help"}, &out); err != nil || !strings.Contains(out.String(), "ecs service-status") || !strings.Contains(out.String(), "ec2") || !strings.Contains(out.String(), "--max-items") {
		t.Fatal(out.String(), err)
	}
	t.Setenv("PERMIT_ECS_CLUSTER", "")
	out.Reset()
	if err := client(dir, []string{"ecs", "help"}, &out); err != nil || strings.Contains(out.String(), "--cluster") || !strings.Contains(out.String(), "list-clusters") {
		t.Fatal(err, out.String())
	}
	out.Reset()
	if err := client(dir, []string{"eks", "describe-cluster", "help"}, &out); err != nil || !strings.Contains(out.String(), "cluster.status") {
		t.Fatal(err, out.String())
	}
}
