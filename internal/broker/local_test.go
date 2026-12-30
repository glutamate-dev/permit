package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/cli/proxy"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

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
 "--profile test --region eu-central-1 --no-cli-pager --output json --color off ecs list-services --cluster=demo --max-items=1000 --page-size 100") echo '{"serviceArns":["demo"],"NextToken":"more"}';;
 "--profile test --region eu-central-1 --no-cli-pager --no-paginate --output json --color off ecs list-services --cluster=demo --max-results=5") echo '{"serviceArns":["five"]}';;
 "--profile test --region eu-central-1 --no-cli-pager --output json --color off eks list-clusters --max-items=200") echo '{"clusters":["primary"],"NextToken":"more"}';;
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
	b := AWS{testfixture.Scope, awscli.HostCLI(testfixture.Scope, context.Background(), home, path)}
	for line, want := range map[string]string{"ecs list-services --cluster demo": `"demo"`, "ecs list-services --cluster demo --max-results 5": `"five"`} {
		if out, err := b.Tracked(strings.Fields(line), testfixture.Journal(t, t.TempDir())); err != nil || !strings.Contains(string(out), want) {
			t.Fatal(line, string(out), err)
		}
	}
	out, err := b.Tracked(strings.Fields("ecs service-status --cluster demo"), testfixture.Journal(t, t.TempDir()))
	if err != nil || strings.Contains(string(out), "hidden") || !strings.Contains(string(out), "_permitTruncated") {
		t.Fatal(string(out), err)
	}
	if out, err = b.Tracked(strings.Fields("eks list-clusters --max-items 200"), testfixture.Journal(t, t.TempDir())); err != nil || !strings.Contains(string(out), "primary") || strings.Contains(string(out), "hidden") {
		t.Fatal(string(out), err)
	}
	if out, err = b.Tracked(strings.Fields("ec2 describe-instances"), testfixture.Journal(t, t.TempDir())); err == nil || out != nil || strings.Contains(err.Error(), "hidden") {
		t.Fatal("CLI error leaked")
	}
	var w bounded.Output
	if _, err = io.Copy(&w, bytes.NewReader(make([]byte, bounded.MaxOutput+1))); err == nil {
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
	b := AWS{testfixture.Scope, testfixture.Read}
	done := make(chan struct{})
	journal := testfixture.Journal(t, t.TempDir())
	go func() { defer close(done); requestHandler(b.Handle).serve(ctx, dir, &log, journal) }()
	var wg sync.WaitGroup
	for _, line := range []string{"sts get-caller-identity", "ecs list-clusters", "ecs list-services --cluster demo", "ecs describe-services --cluster demo --services api", "secret operation"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var out bytes.Buffer
			err := proxy.Client(path, strings.Fields(line), &out)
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
	if strings.Contains((&log).String(), "secret") || strings.Contains((&log).String(), "demo") {
		t.Error((&log).String())
	}
	files, err := os.ReadDir(path)
	if err != nil || len(files) != 0 {
		t.Fatal("leftover session data", files, err)
	}
	if err = proxy.Client("", []string{"sts", "get-caller-identity"}, io.Discard); !errors.Is(err, ipc.ErrUnavailable) {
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
	b := AWS{testfixture.Scope, func(...string) ([]byte, error) { t.Fatal("called host"); return nil, nil }}
	stale, _ := json.Marshal(ipc.Request{Args: strings.Fields("ecs list-clusters"), Sent: time.Now().Add(-time.Hour)})
	for _, input := range [][]byte{stale, []byte("{"), make([]byte, 8193)} {
		name := "request-1.json"
		file := filepath.Join(path, name)
		if err = os.WriteFile(file, input, 0600); err != nil {
			t.Fatal(err)
		}
		requestHandler(b.Handle).server(io.Discard, nil).Process(dir, name)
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
	b := AWS{testfixture.Scope, func(args ...string) ([]byte, error) {
		if !signedIn {
			if args[0] != "sts" {
				t.Fatal("service call before sign-in", args)
			}
			return nil, expired
		}
		return testfixture.Read(args...)
	}}
	read := []string{"ecs", "list-clusters"}
	if data, err := b.Tracked(read, testfixture.Journal(t, t.TempDir())); !errors.Is(err, expired) || data != nil {
		t.Fatal(string(data), err)
	}
	signedIn = true
	if data, err := b.Tracked(read, testfixture.Journal(t, t.TempDir())); err != nil || len(data) == 0 {
		t.Fatal(string(data), err)
	}
}

func TestRolePinChecksEveryRead(t *testing.T) {
	s := testfixture.Scope
	s.RoleID = "AROA12345678901234567"
	id := awscli.Identity{Account: s.Account, Arn: "arn:aws:sts::" + s.Account + ":assumed-role/Diagnostics/session1", UserId: s.RoleID + ":session1"}
	calls := 0
	b := AWS{s, func(args ...string) ([]byte, error) {
		if args[0] == "sts" {
			return json.Marshal(id)
		}
		calls++
		return testfixture.Read(args...)
	}}
	check := func(want bool) {
		t.Helper()
		before := calls
		result, err := b.Tracked([]string{"ecs", "list-clusters"}, testfixture.Journal(t, t.TempDir()))
		if want && (err != nil || calls != before+1) || !want && (err == nil || calls != before || result != nil) {
			t.Fatalf("calls=%d result=%s error=%v", calls, result, err)
		}
	}
	check(true)
	id.UserId = s.RoleID + ":session2"
	id.Arn = strings.ReplaceAll(id.Arn, "session1", "session2")
	check(true)
	data, err := b.Tracked([]string{"sts", "get-caller-identity"}, testfixture.Journal(t, t.TempDir()))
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
