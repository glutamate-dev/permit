package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

const changeRole = "AROA12345678901234567"

type changeECSFixture struct {
	writes                        []string
	badRole, changed, unconfirmed bool
	taskRole                      string
	last, live                    string
	stateful, applied, denied     bool
	draining, failed              bool
}

func (f *changeECSFixture) broker(t *testing.T) *AWS {
	s := testfixture.Scope
	s.RoleID = changeRole
	prefix := "arn:aws:ecs:" + s.Region + ":" + s.Account + ":"
	service := func(count int, revision, id string) string {
		return fmt.Sprintf(`{"serviceArn":"%sservice/demo/worker","clusterArn":"%scluster/demo","serviceName":"worker","createdAt":"2026-09-10","status":"ACTIVE","schedulingStrategy":"REPLICA","taskDefinition":"%stask-definition/worker:%s","desiredCount":%d,"runningCount":%d,"pendingCount":0,"deploymentController":{"type":"ECS"},"deploymentConfiguration":{"strategy":"ROLLING"},"deployments":[{"status":"PRIMARY","id":"%s","taskDefinition":"%stask-definition/worker:%s","rolloutState":"COMPLETED"}],"events":[{"message":"private"}]}`, prefix, prefix, prefix, revision, count, count, id, prefix, revision)
	}
	return &AWS{s, func(args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		last := f.last
		f.last = cmd
		if cmd == "sts get-caller-identity" {
			role := changeRole
			if f.badRole {
				role = "AROA00000000000000000"
			}
			return []byte(fmt.Sprintf(`{"Account":"%s","Arn":"arn:aws:sts::%s:assumed-role/Deploy/session","UserId":"%s:session"}`, s.Account, s.Account, role)), nil
		}
		if last != "sts get-caller-identity" {
			t.Errorf("missing role verification before %s", cmd)
		}
		switch {
		case cmd == "ecs describe-services --cluster demo --services worker":
			if f.live != "" {
				current := f.live
				if f.applied && f.draining {
					current = strings.Replace(current, `"rolloutState":"COMPLETED"}`, `"rolloutState":"IN_PROGRESS"},{"status":"ACTIVE","id":"old","taskDefinition":"`+prefix+`task-definition/worker:6"}`, 1)
				}
				if f.applied && f.failed {
					current = strings.Replace(current, `"rolloutState":"COMPLETED"`, `"rolloutState":"FAILED"`, 1)
				}
				if f.changed {
					current = strings.Replace(current, `"id":"updated"`, `"id":"concurrent"`, 1)
				}
				return []byte(`{"services":[` + current + `],"failures":[]}`), nil
			}
			id := "old"
			if f.changed {
				id = "new"
			}
			return []byte(`{"services":[` + service(2, "6", id) + `],"failures":[]}`), nil
		case strings.HasPrefix(cmd, "ecs describe-task-definition --task-definition "+prefix+"task-definition/worker:"):
			role := "task-role"
			value := "private"
			if strings.HasSuffix(args[3], ":7") {
				value = "private-updated"
				if f.taskRole != "" {
					role = f.taskRole
				}
			}
			return []byte(fmt.Sprintf(`{"taskDefinition":{"taskDefinitionArn":"%s","status":"ACTIVE","taskRoleArn":"%s","executionRoleArn":"execution-role","containerDefinitions":[{"name":"web","image":"test/worker:stable","environment":[{"value":"%s"}]}]}}`, args[3], role, value)), nil
		case strings.HasPrefix(cmd, "ecs update-service "):
			f.writes = append(f.writes, cmd)
			if f.denied {
				return nil, changes.ErrWriteRejected
			}
			if f.stateful && f.applied {
				if cmd != "ecs update-service --cluster "+prefix+"cluster/demo --service worker --desired-count 2 --task-definition "+prefix+"task-definition/worker:6" {
					t.Error(cmd)
				}
				f.applied = false
				f.live = service(2, "6", "restored")
				return []byte(`{"service":` + f.live + `}`), nil
			}
			f.applied = true
			if f.unconfirmed {
				return nil, errors.New("private upstream error")
			}
			rev, count, id := "6", 2, "old"
			if strings.Contains(cmd, "--task-definition ") {
				rev, id = "7", "updated"
			}
			if strings.Contains(cmd, "--force-new-deployment") {
				id = "restarted"
			}
			if strings.Contains(cmd, "--desired-count 3") {
				count = 3
			}
			f.live = service(count, rev, id)
			return []byte(`{"service":` + f.live + `}`), nil
		}
		t.Errorf("unexpected command %s", cmd)
		return nil, policy.ErrDenied
	}}
}

func testSpec(t *testing.T, line string) changes.Spec {
	t.Helper()
	v, err := changes.ParseProposal(line)
	if err != nil || len(v) != 1 {
		t.Fatal(err)
	}
	return v[0]
}

func TestChangeECS(t *testing.T) {
	ctx := context.Background()
	allowed := func() bool { return true }
	for line, want := range map[string]string{
		"ecs worker restart":                 "--force-new-deployment",
		"ecs worker desired=3":               "--desired-count 3",
		"ecs worker desired=3 task=worker:7": "--desired-count 3 --task-definition arn:aws:ecs:eu-central-1:000000000000:task-definition/worker:7",
	} {
		f := new(changeECSFixture)
		b := f.broker(t)
		x, err := b.ecs().Inspect(ctx, testSpec(t, line), allowed)
		if err != nil || len(f.writes) != 0 {
			t.Fatal(line, err, f.writes)
		}
		if err = x.Apply(); err != nil || len(f.writes) != 1 || f.writes[0] != "ecs update-service --cluster "+b.ECSPrefix()+"cluster/demo --service worker "+want {
			t.Fatal(err, f.writes)
		}
	}
	f := new(changeECSFixture)
	b := f.broker(t)
	for _, line := range []string{"ecs worker desired=2", "ecs worker task=other:7", "ecs worker task=worker:6"} {
		if _, err := b.ecs().Inspect(ctx, testSpec(t, line), allowed); err == nil {
			t.Error(line)
		}
	}
	f.taskRole = "new-role"
	if _, err := b.ecs().Inspect(ctx, testSpec(t, "ecs worker task=worker:7"), allowed); !errors.Is(err, policy.ErrDenied) {
		t.Fatal(err)
	}
	f.taskRole = ""
	x, err := b.ecs().Inspect(ctx, testSpec(t, "ecs worker task=worker:7"), allowed)
	if err != nil {
		t.Fatal(err)
	}
	f.changed = true
	if err = x.Apply(); !errors.Is(err, changes.ErrDrift) || len(f.writes) > 0 {
		t.Fatal("changed service", err, f.writes)
	}
	f.changed = false
	x, err = b.ecs().Inspect(ctx, testSpec(t, "ecs worker restart"), allowed)
	if err != nil {
		t.Fatal(err)
	}
	f.badRole = true
	if err = x.Apply(); !errors.Is(err, changes.ErrDrift) || len(f.writes) != 0 {
		t.Fatal(err)
	}
	f.badRole = false
	f.unconfirmed = true
	if err = x.Apply(); !errors.Is(err, changes.ErrUnconfirmed) || len(f.writes) != 1 {
		t.Fatal(err)
	}
}

func TestChangeAWSAttempts(t *testing.T) {
	home := testfixture.PhysicalDir(t)
	cli := filepath.Join(home, "fixture")
	if err := os.WriteFile(cli, []byte("#!/bin/sh\nprintf '%s' \"$AWS_MAX_ATTEMPTS\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	call := awscli.HostCLI(testfixture.Scope, context.Background(), home, cli)
	for op, want := range map[string]string{"describe-services": "2", "update-service": "1"} {
		out, err := call("ecs", op)
		if string(out) != want || err != nil {
			t.Fatal(op, err, string(out))
		}
	}
}

// Forget the saved scope as the operator would by removing its file.
func removeCheckout(t *testing.T, home string) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(settings.Dir(home), strings.Repeat("?", 64)+".json"))
	if err != nil || len(files) != 1 || os.Remove(files[0]) != nil {
		t.Fatal(err, files)
	}
}

func TestChangeECSScope(t *testing.T) {
	for _, name := range []string{"removed", "changed role", "changed service", "changed login"} {
		t.Run(name, func(t *testing.T) {
			home, cwd := testfixture.PhysicalDir(t), testfixture.PhysicalDir(t)
			ctx := context.Background()
			ecs := new(changeECSFixture)
			b := ecs.broker(t)
			if _, err := settings.Checkout(home, cwd, &b.Scope); err != nil {
				t.Fatal(err)
			}
			j, err := audit.OpenSession(home, cwd, audit.SessionInfo{Provider: "session", Effective: audit.Evidence(changeGrants(b).Rules("session")), Agent: "sh", Account: "0000", Region: b.Region})
			if err != nil {
				t.Fatal(err)
			}
			defer j.Close(false)
			q := newChangeQueue(ctx, j, home, cwd, "sh", b)
			f := &changeFixture{q: q}
			r := f.request(t, "propose", "ecs worker restart")
			decideForTest(t, q, r.ID, "approve")
			switch name {
			case "removed":
				removeCheckout(t, home)
			case "changed role":
				s := b.Scope
				s.RoleID = "AROA00000000000000000"
				if _, err := settings.Checkout(home, cwd, &s); err != nil {
					t.Fatal(err)
				}
			case "changed service":
				ecs.changed = true
			case "changed login":
				ecs.badRole = true
			}
			q.poll(ctx)
			if got := f.request(t, "status", r.ID); got.State != "stale" || len(ecs.writes) > 0 {
				t.Fatal(got, ecs.writes)
			}
			if name == "removed" || name == "changed role" {
				ecs.last = ""
				_, err := q.handle([]string{"ecs", "describe-services", "--cluster", "demo", "--services", "worker"}, j)
				if !errors.Is(err, policy.ErrDenied) || ecs.last != "" {
					t.Fatal("continued to read after losing scope", err, ecs.last)
				}
			}
		})
	}
}

func TestChangeECSRecoveryDrift(t *testing.T) {
	ctx := context.Background()
	f := &changeECSFixture{stateful: true, draining: true}
	b := f.broker(t)
	current := func() bool { return true }
	x, err := b.ecs().Inspect(ctx, testSpec(t, "ecs worker desired=3 task=worker:7"), current)
	if err != nil || x.Apply() != nil {
		t.Fatal(err)
	}
	r := changes.Restoration{Original: x.Preview, Accepted: x.Accepted()}
	inverse, ok := x.Preview.Inverse()
	if !ok {
		t.Fatal(x.Preview)
	}
	undo, err := b.ecs().Prepare(ctx, inverse, current, &r)
	if err != nil {
		t.Fatal(err)
	}
	f.changed = true
	if err = undo.Apply(); !errors.Is(err, changes.ErrDrift) || len(f.writes) != 1 {
		t.Fatal("overwrote a concurrent deployment", err, f.writes)
	}
	if _, err = b.ecs().Prepare(ctx, inverse, current, &r); !errors.Is(err, changes.ErrDrift) {
		t.Fatal(err)
	}
	f.changed = false
	f.taskRole = "other"
	if _, err = b.ecs().Prepare(ctx, inverse, current, &r); !errors.Is(err, policy.ErrDenied) {
		t.Fatal(err)
	}
	if len(f.writes) != 1 {
		t.Fatal(f.writes)
	}
}

func TestChangeECSReadback(t *testing.T) {
	ctx := context.Background()
	f := new(changeECSFixture)
	b := f.broker(t)
	authorized := func() bool { return true }
	x, err := b.ecs().Inspect(ctx, testSpec(t, "ecs worker desired=3 task=worker:7"), authorized)
	if err != nil || x.Apply() != nil {
		t.Fatal(err)
	}
	updated := f.live
	for _, tc := range []struct {
		name, live string
		want       changes.WorkloadState
	}{
		{"old value", "", changes.Progressing},
		{"fewer tasks", strings.Replace(updated, `"runningCount":3`, `"runningCount":1`, 1), changes.Progressing},
		{"pending tasks", strings.Replace(updated, `"pendingCount":0`, `"pendingCount":1`, 1), changes.Progressing},
		{"counts unknown", strings.Replace(updated, `"pendingCount":0,`, "", 1), changes.CheckUnknown},
		{"other version", strings.ReplaceAll(updated, "worker:7", "worker:8"), changes.CheckDrift},
		{"other service", strings.Replace(updated, "2026-09-10", "2026-09-11", 1), changes.CheckDrift},
		{"other primary", strings.Replace(updated, "updated", "other", 1), changes.CheckDrift},
		{"other scale", strings.Replace(updated, `"desiredCount":3`, `"desiredCount":4`, 1), changes.CheckDrift},
		{"invalid primary", strings.Replace(updated, "PRIMARY", "ACTIVE", 1), changes.CheckUnknown},
		{"in progress", strings.Replace(updated, "COMPLETED", "IN_PROGRESS", 1), changes.Progressing},
		{"failure", strings.Replace(updated, "COMPLETED", "FAILED", 1), changes.RolloutFailed},
		{"unrecognized", strings.Replace(updated, "COMPLETED", "OTHER", 1), changes.CheckUnknown},
		{"no rollout field", strings.Replace(updated, `,"rolloutState":"COMPLETED"`, "", 1), changes.Ready},
		{"ready", updated, changes.Ready},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.live = tc.live
			if got := x.Observe(ctx); got != tc.want {
				t.Fatal(got, tc.want)
			}
		})
	}
	f.draining = true
	if got := x.Observe(ctx); got != changes.Progressing {
		t.Fatal("old deployment still present", got)
	}
	f.draining = false
	f.badRole = true
	if got := x.Observe(ctx); got != changes.CheckUnknown {
		t.Fatal("role changed", got)
	}
	if len(f.writes) != 1 {
		t.Fatal("duplicate write")
	}
}

func TestChangeECSDegraded(t *testing.T) {
	ctx := context.Background()
	f := &changeECSFixture{stateful: true}
	b := f.broker(t)
	current := func() bool { return true }
	s := testSpec(t, "ecs worker desired=3 task=worker:7")
	x, err := b.ecs().Inspect(ctx, s, current)
	if err != nil {
		t.Fatal(err)
	}
	before, err := b.ecs().Service("worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	before.Deployments[0].RolloutState = "FAILED"
	*before.RunningCount = 0
	raw, err := json.Marshal(before)
	if err != nil {
		t.Fatal(err)
	}
	f.live = string(raw)
	repair, err := b.ecs().Inspect(ctx, s, current)
	if err != nil || changes.Digest(repair.Preview) != changes.Digest(x.Preview) {
		t.Fatal("health blocked repair", err)
	}
	if err = x.Apply(); err != nil {
		t.Fatal(err)
	}
	f.failed = true
	r := changes.Restoration{Original: x.Preview, Accepted: x.Accepted(), RequireFailure: true}
	inverse, ok := x.Preview.Inverse()
	if !ok {
		t.Fatal(x.Preview)
	}
	undo, err := b.ecs().Prepare(ctx, inverse, current, &r)
	if err != nil {
		t.Fatal(err)
	}
	f.failed = false
	if err = undo.Apply(); !errors.Is(err, changes.ErrDrift) || len(f.writes) != 1 {
		t.Fatal("failure cleared before recovery", err, f.writes)
	}
	if _, err = b.ecs().Prepare(ctx, inverse, current, &r); !errors.Is(err, changes.ErrDrift) {
		t.Fatal("recovered since last poll", err)
	}
}
