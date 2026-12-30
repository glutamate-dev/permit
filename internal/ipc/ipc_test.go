package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/policy"
)

func start(t *testing.T, handle Handler) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "x")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, dir, handle) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	await(t, dir)
	return dir
}

func await(t *testing.T, dir string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !Alive(dir); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the helper did not start")
		}
	}
}

func echo(_ context.Context, r Request) (json.RawMessage, error) {
	switch r.Args[0] {
	case "refuse":
		return nil, policy.Denied("no\nnext step")
	case "fail":
		return nil, errors.New("broken")
	case "escape":
		return nil, errors.New("\x1b[2J")
	}
	return json.Marshal(r.Args[0] + " " + r.Agent + " " + r.Dir)
}

func TestExchange(t *testing.T) {
	dir := start(t, echo)
	began := time.Now()
	data, err := Exchange(dir, Request{Args: []string{"hello"}, Agent: "codex", Dir: "/x"})
	if err != nil || string(data) != `"hello codex /x"` {
		t.Fatal(string(data), err)
	}
	if took := time.Since(began); took > time.Second {
		t.Error("slow", took)
	}
	if _, err := Exchange(dir, Request{Args: []string{"refuse"}}); policy.Code(err) != "refused" || !strings.Contains(err.Error(), "next step") {
		t.Error(err)
	}
	if _, err := Exchange(dir, Request{Args: []string{"fail"}}); err == nil || err.Error() != "broken" {
		t.Error(err)
	}
	if _, err := Exchange(dir, Request{Args: []string{"escape"}}); err == nil || strings.Contains(err.Error(), "\x1b") {
		t.Errorf("%q", err)
	}
	if _, err := Exchange(dir, Request{Args: []string{strings.Repeat("a", maxRequest)}}); policy.Code(err) != "usage" {
		t.Error(err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Error("files left", left)
	}
}

func TestManySessions(t *testing.T) {
	var most, now atomic.Int32
	dir := start(t, func(ctx context.Context, r Request) (json.RawMessage, error) {
		n := now.Add(1)
		defer now.Add(-1)
		for old := most.Load(); n > old && !most.CompareAndSwap(old, n); old = most.Load() {
		}
		time.Sleep(20 * time.Millisecond)
		return json.Marshal(r.Args[0])
	})
	var all sync.WaitGroup
	for i := range 40 {
		all.Add(1)
		go func() {
			defer all.Done()
			want := fmt.Sprintf(`"%d"`, i)
			if data, err := Exchange(dir, Request{Args: []string{fmt.Sprint(i)}}); err != nil || string(data) != want {
				t.Error(i, string(data), err)
			}
		}()
	}
	all.Wait()
	if n := most.Load(); n < 2 || n > parallel {
		t.Error(n, "at once")
	}
}

// Every agent can write there. Nothing in the directory may be followed,
// waited for or handled twice.
func TestHostileFiles(t *testing.T) {
	var calls atomic.Int32
	dir := start(t, func(ctx context.Context, r Request) (json.RawMessage, error) {
		calls.Add(1)
		return json.RawMessage(`1`), nil
	})
	outside := filepath.Join(t.TempDir(), "outside")
	fresh, _ := json.Marshal(Request{Args: []string{"x"}, Sent: time.Now()})
	os.WriteFile(outside, fresh, 0600)
	write := func(name string, data []byte) {
		tmp := filepath.Join(dir, "tmp-"+name)
		if err := errors.Join(os.WriteFile(tmp, data, 0600), os.Rename(tmp, filepath.Join(dir, name))); err != nil {
			t.Fatal(err)
		}
	}
	os.Symlink(outside, filepath.Join(dir, "request-1.json"))
	os.Mkdir(filepath.Join(dir, "request-2.json"), 0700)
	old, _ := json.Marshal(Request{Args: []string{"x"}, Sent: time.Now().Add(-time.Hour)})
	future, _ := json.Marshal(Request{Args: []string{"x"}, Sent: time.Now().Add(time.Hour)})
	write("request-3.json", old)
	write("request-4.json", future)
	write("request-5.json", []byte(`{"Args":["x"],"Extra":1}`))
	write("request-6.json", make([]byte, maxRequest+1))
	write("request-7.json", []byte(`{}`))
	// A reply must not follow a link that waits for it.
	os.Symlink(outside, filepath.Join(dir, "request-8.json.reply"))
	write("request-8.json", fresh)
	for deadline := time.Now().Add(5 * time.Second); calls.Load() == 0 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
	}
	if _, err := Exchange(dir, Request{Args: []string{"x"}}); err != nil {
		t.Error("stuck", err)
	}
	time.Sleep(100 * time.Millisecond)
	if n := calls.Load(); n != 2 {
		t.Error(n, "calls")
	}
	if data, _ := os.ReadFile(outside); string(data) != string(fresh) {
		t.Error("wrote through a link")
	}
}

func TestForgedReplies(t *testing.T) {
	for _, r := range []Reply{{}, {Data: json.RawMessage(`1`), Error: "x"}, {Error: "\x1b[31m"}, {Problem: &policy.Problem{Code: "approved", Hint: "x"}}, {Problem: &policy.Problem{Code: "usage", Hint: "\a"}}, {Error: strings.Repeat("x", 1<<20)}} {
		if r.valid() {
			t.Errorf("%.60v", r)
		}
	}
}

func TestDirectory(t *testing.T) {
	dir := start(t, echo)
	if err := Serve(context.Background(), dir, echo); err != ErrRunning {
		t.Error("two helpers", err)
	}
	// macOS removes old files from /private/tmp.
	os.RemoveAll(dir)
	await(t, dir)
	if _, err := Exchange(dir, Request{Args: []string{"x"}}); err != nil {
		t.Error(err)
	}
	other := t.TempDir()
	os.Chmod(other, 0755)
	if err := Serve(context.Background(), other, echo); err == nil {
		t.Error("used a directory that others can read")
	}
	if _, err := Exchange(filepath.Join(other, "none"), Request{Args: []string{"x"}}); err != ErrNoHelper {
		t.Error(err)
	}
	stopped := filepath.Join(t.TempDir(), "x")
	os.Mkdir(stopped, 0700)
	os.WriteFile(filepath.Join(stopped, "helper"), nil, 0600)
	if Alive(stopped) {
		t.Error("a stopped helper looks alive")
	}
}
