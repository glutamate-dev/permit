package broker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

// Run the real client and host broker across the sandbox boundary. All
// provider calls use the local TLS fixture and a synthetic ECS identity.
func TestNativeChanges(t *testing.T) {
	if os.Getenv("PERMIT_TEST_NATIVE") != "1" {
		t.Skip("opt-in native changes test")
	}
	binary := os.Getenv("PERMIT_TEST_BINARY")
	if binary == "" {
		binary = filepath.Join("..", "..", "permit")
	}
	exe, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	home, workspace := testfixture.PhysicalDir(t), testfixture.PhysicalDir(t)
	t.Setenv("TMPDIR", testfixture.PhysicalDir(t))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "synthetic")
	t.Setenv("KUBE_TOKEN", "synthetic")
	t.Setenv("MYSQL_PWD", "synthetic")
	k, patches := localChangeKube(t, home, workspace)
	ecs := new(changeECSFixture)
	b := ecs.broker(t)
	if _, err = settings.Checkout(home, workspace, &b.Scope); err != nil {
		t.Fatal(err)
	}
	if err = settings.SwitchOff(home, workspace, []string{"aws.sqs.list-queues"}); err != nil {
		t.Fatal(err)
	}
	switches, _ := filepath.Glob(filepath.Join(settings.Dir(home), "access-*.json"))
	if len(switches) != 1 {
		t.Fatal(switches)
	}
	mode := session.Options{Protected: k.Protected}
	path, err := os.MkdirTemp("/private/tmp", "permit-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(path)
	if err = mode.LinkClients(path, exe); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	j, err := audit.OpenSession(home, workspace, audit.SessionInfo{Provider: "changes", Effective: audit.Evidence(changeGrants(k, b).Rules("session")), Agent: "sh", Account: "0000", Region: b.Region})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	q := newChangeQueue(ctx, j, home, workspace, "sh", k, b)
	served, watched := make(chan struct{}), make(chan struct{})
	go func() { defer close(served); q.handle.serve(ctx, root, io.Discard, j) }()
	go func() { defer close(watched); q.watch(ctx) }()
	defer func() {
		cancel()
		<-served
		<-watched
		if err := j.Close(t.Failed()); err != nil {
			t.Error(err)
		}
	}()
	run := func(agent, script string, params ...string) string {
		t.Helper()
		base, err := session.Build(agent, nil, path, home, workspace, mode)
		if err != nil {
			t.Fatal(err)
		}
		args := append(probeArgs(t, agent, base), "/bin/sh", "-c", "set -eu\n"+script, "fixture")
		cmd := exec.CommandContext(ctx, base.Path, append(args, params...)...)
		cmd.Env, cmd.Dir = base.Env, workspace
		out, err := cmd.CombinedOutput()
		if err != nil || strings.Contains(string(out), "synthetic") || strings.Contains(string(out), "registry.test") {
			t.Fatal(agent, err, string(out))
		}
		return string(out)
	}
	var r changes.Receipt
	out := run("sh", `printf '%s\n' "$1" | permit changes propose`, mixedRelease)
	if json.Unmarshal([]byte(out), &r) != nil || r.State != "pending" || !changes.IDPattern.MatchString(r.ID) {
		t.Fatal(out)
	}
	review, _ := settings.GrantFile(home, "change", r.ID)
	decision, _ := settings.GrantFile(home, "decision", r.ID)
	for _, agent := range []string{"codex", "claude", "sh"} {
		out = run(agent, `
test -z "${PERMIT_MODE-}"
test "$KUBECONFIG" = /dev/null
test -z "${AWS_SECRET_ACCESS_KEY-}${KUBE_TOKEN-}${MYSQL_PWD-}"
for file in "$2" "$4" "$5" "$6"; do
  if cat "$file" >/dev/null 2>&1; then exit 6; fi
done
if (echo denied > "$3") 2>/dev/null; then exit 7; fi
if (echo denied >> "$6") 2>/dev/null; then exit 14; fi
permit access on git --yes && exit 15 || test "$?" -eq 3
permit access && exit 16 || test "$?" -eq 3
permit changes scope
kubectl scope
permit changes status "$1"
permit changes review "$1" && exit 8 || test "$?" -eq 3
permit changes rollback "$1" && exit 11 || test "$?" -eq 3
aws ecs update-service --cluster demo --service worker --desired-count 3 && exit 9 || test "$?" -eq 3
kubectl patch deployment api --type=json --patch='[]' && exit 10 || test "$?" -eq 3
`, r.ID, review, decision, k.Grant.ConfigFiles[0], j.File.Name(), switches[0])
		for _, want := range []string{"shop", "demo", "pending"} {
			if !strings.Contains(out, want) {
				t.Fatal(agent, out)
			}
		}
	}
	if patches.Load() != 0 || len(ecs.writes) > 0 {
		t.Fatal("unapproved write")
	}
	decideForTest(t, q, r.ID, "approve")
	for until := time.Now().Add(10 * time.Second); ; {
		status, err := q.receipt(r.ID)
		if err != nil {
			t.Fatal(err)
		}
		if status.State == "applied" {
			break
		}
		if time.Now().After(until) {
			t.Fatal("no agent notice")
		}
		time.Sleep(20 * time.Millisecond)
	}
	out = run("sh", `permit changes scope`)
	if !strings.Contains(out, "change set "+r.ID+" · applied") {
		t.Fatal(out)
	}
	record := j.File.Name() + "." + r.ID + ".json"
	if _, err := os.Stat(record); err != nil {
		t.Fatal(err)
	}
	for _, agent := range []string{"codex", "claude", "sh"} {
		out = run(agent, `
if cat "$2" >/dev/null 2>&1; then exit 12; fi
if (echo denied >> "$2") 2>/dev/null; then exit 13; fi
permit changes status "$1"
`, r.ID, record)
		var got changes.Receipt
		if json.Unmarshal([]byte(out), &got) != nil || got.State != "applied" {
			t.Fatal(agent, out)
		}
	}
	cancel()
	<-watched
	if patches.Load() != 1 || len(ecs.writes) != 1 {
		t.Fatal(patches.Load(), ecs.writes)
	}
}

// Use the installed AWS CLI's own argument parser, serializer and retry
// behavior. The test wrapper fixes the endpoint to loopback and disables signing.
func TestNativeChangeECS(t *testing.T) {
	const ecsPrefix = "AmazonEC2ContainerServiceV20141113."
	if os.Getenv("PERMIT_TEST_NATIVE") != "1" {
		t.Skip("opt-in AWS CLI test")
	}
	cli, err := awscli.TrustedCLI()
	if err != nil {
		t.Skip(err)
	}
	home := testfixture.PhysicalDir(t)
	if err = os.Mkdir(filepath.Join(home, ".aws"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(home, ".aws", "config"), []byte("[profile test]\nregion=eu-central-1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fixture := new(changeECSFixture)
	fake := fixture.broker(t)
	prefix := fake.ECSPrefix()
	var mu sync.Mutex
	var updates atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		target := r.Header.Get("X-Amz-Target")
		if r.Method != "POST" || r.URL.Path != "/" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected request", r.Method, r.URL.Path)
			w.WriteHeader(403)
			return
		}
		if target == "" && r.FormValue("Action") == "GetCallerIdentity" {
			fake.call("sts", "get-caller-identity")
			w.Header().Set("Content-Type", "text/xml")
			io.WriteString(w, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:sts::000000000000:assumed-role/Deploy/session</Arn><UserId>AROA12345678901234567:session</UserId><Account>000000000000</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
			return
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		var args []string
		switch target {
		case ecsPrefix + "DescribeServices":
			if !reflect.DeepEqual(body, map[string]any{"cluster": "demo", "services": []any{"worker"}}) {
				t.Error(body)
			}
			args = []string{"ecs", "describe-services", "--cluster", "demo", "--services", "worker"}
		case ecsPrefix + "DescribeTaskDefinition":
			task, _ := body["taskDefinition"].(string)
			if len(body) != 1 || task != prefix+"task-definition/worker:6" && task != prefix+"task-definition/worker:7" {
				t.Error(body)
			}
			args = []string{"ecs", "describe-task-definition", "--task-definition", task}
		case ecsPrefix + "UpdateService":
			attempt := updates.Add(1)
			want := map[string]any{"cluster": prefix + "cluster/demo", "service": "worker"}
			if body["forceNewDeployment"] == true {
				want["forceNewDeployment"] = true
				if !reflect.DeepEqual(body, want) {
					t.Error("wrong restart", body)
				}
				if attempt == 3 {
					w.WriteHeader(400)
					io.WriteString(w, `{"__type":"AccessDeniedException","message":"forbidden by synthetic fixture"}`)
					return
				}
				w.WriteHeader(503)
				io.WriteString(w, `{"__type":"ServiceUnavailableException"}`)
				return
			}
			task := prefix + "task-definition/worker:7"
			want["taskDefinition"] = task
			want["desiredCount"] = float64(3)
			if !reflect.DeepEqual(body, want) {
				t.Error("wrong update", body)
			}
			args = []string{"ecs", "update-service", "--cluster", prefix + "cluster/demo", "--service", "worker", "--desired-count", "3", "--task-definition", task}
		default:
			t.Error("unexpected operation", target)
			w.WriteHeader(403)
			return
		}
		data, err := fake.call(args...)
		if err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		w.Write(data)
	}))
	defer api.Close()
	wrapper := filepath.Join(home, "aws-loopback")
	if err = os.WriteFile(wrapper, []byte("#!/bin/sh\nexec "+cli+" --no-sign-request --endpoint-url "+api.URL+" \"$@\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	b := AWS{fake.Scope, awscli.HostCLI(fake.Scope, ctx, home, wrapper)}
	for i, line := range []string{"ecs worker desired=3 task=worker:7", "ecs worker restart", "ecs worker restart"} {
		x, err := b.ecs().Inspect(ctx, testSpec(t, line), func() bool { return true })
		if err != nil {
			t.Fatal(line, err)
		}
		err = x.Apply()
		if i == 0 && err != nil || i == 1 && !errors.Is(err, changes.ErrUnconfirmed) || i == 2 && !errors.Is(err, changes.ErrWriteRejected) || updates.Load() != int32(i+1) {
			t.Fatal(line, err, updates.Load())
		}
		if i == 0 {
			if got := x.Observe(ctx); got != changes.Ready {
				t.Fatal("AWS CLI readback", got)
			}
		}
	}
}
