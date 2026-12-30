// Package ipc connects sandboxed commands with the helper through files. It
// works without network access. Every session of the user shares one directory.
// All agents can write there, so a request proves nothing about who sent it.
package ipc

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/policy"
)

type Request struct {
	Args  []string
	Dir   string // where the command was called
	Agent string // as the caller describes itself
	Sent  time.Time
}

type Reply struct {
	Data    json.RawMessage `json:",omitempty"`
	Error   string          `json:",omitempty"`
	Problem *policy.Problem `json:",omitempty"`
}

const (
	maxRequest = 256 << 10
	maxReply   = 2 * bounded.MaxOutput
	timeout    = 100 * time.Second
	expiry     = 45 * time.Second
)

var (
	requestName = regexp.MustCompile(`^request-[0-9]+\.json$`)

	ErrNoHelper = errors.New("Permit's helper is not running, so there is no AWS access. The person can start it with permit on")
	errWrite    = errors.New("This sandbox is read-only, but Permit needs to write below /private/tmp. The person can start the agent with access to its workspace")
	errReply    = errors.New("Permit's helper did not answer. For a read, try again. The person can check it with permit")
)

// Dir is outside every checkout, in a place that both sandboxes can write.
// Each home has its own.
func Dir(home string) string {
	return fmt.Sprintf("/private/tmp/permit-%d-%.4x", os.Getuid(), sha256.Sum256([]byte(home)))
}

// private rejects a directory that another user created first.
func private(dir string) bool {
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return false
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(owner.Uid) == os.Getuid()
}

// Alive reports whether a helper serves the directory. It holds a lock for as
// long as it lives.
func Alive(dir string) bool {
	if !private(dir) {
		return false
	}
	f, err := os.OpenFile(filepath.Join(dir, "helper"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	return errors.Is(syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB), syscall.EWOULDBLOCK)
}

// Exchange sends one request. A missing reply never leads to a second try.
func Exchange(dir string, r Request) (json.RawMessage, error) {
	if !Alive(dir) {
		return nil, ErrNoHelper
	}
	r.Sent = time.Now()
	data, err := json.Marshal(r)
	if err != nil || len(data) > maxRequest {
		return nil, policy.UsageError("The command is too long")
	}
	tmp, err := os.CreateTemp(dir, "request-")
	if err != nil {
		return nil, errWrite
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	path := tmp.Name() + ".json"
	if errors.Join(err, tmp.Close()) != nil || os.Rename(tmp.Name(), path) != nil {
		return nil, ErrNoHelper
	}
	defer os.Remove(path)
	defer os.Remove(path + ".reply")
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		raw, err := readFile(path+".reply", maxReply)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		var reply Reply
		if err != nil || bounded.DecodeJSON(raw, &reply) != nil || !reply.valid() {
			return nil, errReply
		}
		switch {
		case reply.Problem != nil:
			return nil, reply.Problem
		case reply.Error != "":
			return nil, errors.New(reply.Error)
		}
		return reply.Data, nil
	}
	return nil, errReply
}

// readFile never follows a link or waits for a pipe.
func readFile(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, errReply
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

// Another process of the user could write a reply. Accept one shape and never
// print control characters from it.
func (r Reply) valid() bool {
	given := 0
	for _, ok := range []bool{len(r.Data) > 0 && !bytes.Equal(r.Data, []byte("null")), r.Error != "", r.Problem != nil} {
		if ok {
			given++
		}
	}
	return given == 1 && printable(r.Error) && (r.Problem == nil || printable(r.Problem.Hint) && (r.Problem.Code == "usage" || r.Problem.Code == "refused"))
}

func printable(s string) bool {
	return len(s) <= 16<<10 && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) && r != '\n' }) < 0
}
