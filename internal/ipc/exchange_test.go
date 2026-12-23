package ipc

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/policy"
)

func TestReplyShapeAndBounds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "response")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if raw, err := readReply(path); err != nil || string(raw) != "{}" {
		t.Fatal(err)
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path+".pipe", 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 2*bounded.MaxOutput+1); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path, path + ".link", path + ".pipe", dir} {
		if _, err := readReply(name); err == nil {
			t.Fatal("accepted non-regular or oversized reply", name)
		}
	}
	for _, res := range []Reply{
		{}, {Data: json.RawMessage("null")}, {Data: json.RawMessage("{}"), Error: "ambiguous"},
		{Error: "hidden\x1b[2J"}, {Problem: &policy.Problem{Code: "scope", Hint: "a\nb"}},
		{Problem: &policy.Problem{Code: "unknown", Hint: "message"}},
	} {
		if res.valid() {
			t.Fatal("accepted malformed reply", res)
		}
	}
}

func TestRequestConsumedOnce(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	calls := 0
	handle := Handler(func(args []string) Reply {
		calls++
		return Reply{Data: json.RawMessage("{}")}
	})
	body, err := json.Marshal(Request{Args: []string{"rules"}, Sent: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
		handle.Process(root, name)
	}
	write("unexpected", body)
	write("request-1.json", append(body, '{', '}'))
	write("request-2.json", []byte(strings.Replace(string(body), "{", "{\"Authority\":\"client\",", 1)))
	if err := os.Symlink("unexpected", filepath.Join(dir, "request-3.json")); err != nil {
		t.Fatal(err)
	}
	handle.Process(root, "request-3.json")
	if calls != 0 {
		t.Fatal("invalid request reached the handler")
	}
	write("request-4.json", body)
	handle.Process(root, "request-4.json")
	if calls != 1 {
		t.Fatal("processed a request more than once", calls)
	}
	if _, err := Exchange(dir, []string{strings.Repeat("x", MaxRequest)}); !errors.Is(err, policy.ErrDenied) {
		t.Fatal("sent oversized command", err)
	}
}
