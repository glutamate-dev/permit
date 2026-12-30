package broker

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/request"
	"github.com/glutamate-dev/permit/internal/session"
)

// Exercise the compiled client and the file exchange against a private test
// home. The only approval is made directly by the stand-in for the person.
func TestChangeSetExchange(t *testing.T) {
	w := changeWorld(t)
	program := filepath.Join(w.Home, "permit")
	build(t, program)
	dir := ipc.Dir(w.Home)
	ctx, stop := context.WithTimeout(context.Background(), 30*time.Second)
	served := make(chan error, 1)
	go func() { served <- w.Serve(ctx, dir) }()
	t.Cleanup(func() {
		stop()
		if err := <-served; err != nil {
			t.Error(err)
		}
		os.RemoveAll(dir)
	})
	for !ipc.Alive(dir) {
		if ctx.Err() != nil {
			t.Fatal("helper failed to start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	run := func(code int, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, program, args...)
		cmd.Dir = w.root
		cmd.Env = []string{"HOME=" + w.Home, "PATH=/usr/bin:/bin", session.Variable + "=codex", "AWS_PROFILE=demo", "AWS_REGION=eu-central-1"}
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) || cmd.ProcessState.ExitCode() != code {
			t.Fatalf("%v: %s %v", args, out, err)
		}
		return string(out)
	}
	for _, action := range []string{"withdraw", "approve"} {
		out := run(0, askSteps(stopStep("one"), stopStep("two"))...)
		id := strings.Fields(out)[0]
		if !request.ID.MatchString(id) || !strings.Contains(run(0, "list"), id) || !strings.Contains(run(0, "guide"), id) {
			t.Fatal(out)
		}
		r, err := w.Request(id)
		if err != nil || r.Kind != request.ChangeSet || len(r.Steps) != 2 || r.Profile != "demo" || r.Agent != "codex" {
			t.Fatal(r, err)
		}
		if action == "withdraw" {
			run(0, "withdraw", id)
			if out := run(3, "wait", id); !strings.Contains(out, "Withdrawn") || w.output("writes") != "" {
				t.Fatal(out)
			}
		} else {
			r.Selected = []int{2}
			w.approve(r)
			if out := run(0, "wait", id); !strings.Contains(out, "skipped") || !strings.Contains(out, "worked") ||
				strings.Contains(out, "hunter22") || w.output("writes") != "ecs stop-task --task=two\n" {
				t.Fatal(out)
			}
		}
		if strings.Contains(run(0, "list"), id) {
			t.Error("ended request still pending")
		}
	}
}
