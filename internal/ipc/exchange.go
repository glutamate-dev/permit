package ipc

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/policy"
)

// Exchange sends exactly one request. A missing reply never triggers a retry.
func Exchange(dir string, cmd []string) (Reply, error) {
	if !filepath.IsAbs(dir) || len(cmd) == 0 {
		return Reply{}, ErrUnavailable
	}
	data, err := json.Marshal(Request{Args: cmd, Sent: time.Now()})
	if err != nil || len(data) > MaxRequest {
		return Reply{}, policy.ErrDenied
	}
	tmp, err := os.CreateTemp(dir, "request-")
	if err != nil {
		return Reply{}, ErrUnavailable
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	closeErr := tmp.Close()
	path := tmp.Name() + ".json"
	if err != nil || closeErr != nil || os.Rename(tmp.Name(), path) != nil {
		return Reply{}, ErrUnavailable
	}
	defer os.Remove(path)
	defer os.Remove(path + ".reply")
	timeout := 90 * time.Second
	if len(cmd) == 3 && cmd[0] == "changes" && cmd[1] == "propose" {
		timeout = 5 * time.Minute
	}
	if len(cmd) == 3 && (cmd[0] == "redshift" || cmd[0] == "mysql") && cmd[1] == "query" {
		// Allow for queueing (45s), four AWS calls (20s each) and
		// the bounded database session (40s) before discarding a reply.
		timeout = 3 * time.Minute
	}
	if cmd[0] == "git" {
		// Allow for queueing (45s), one bounded host request (4m) and the
		// final check of an uncertain push (20s).
		timeout = 6 * time.Minute
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		time.Sleep(75 * time.Millisecond)
		raw, err := readReply(path + ".reply")
		if os.IsNotExist(err) {
			if _, err = os.Stat(dir); err != nil {
				return Reply{}, ErrUnavailable
			}
			continue
		}
		if err != nil {
			return Reply{}, ErrUnavailable
		}
		if !bytes.HasSuffix(raw, []byte("\n")) {
			continue
		}
		var res Reply
		if bounded.DecodeJSON(raw, &res) != nil || !res.valid() {
			return Reply{}, ErrUnavailable
		}
		return res, nil
	}
	return Reply{}, ErrUnavailable
}

// The session directory is client-writable. Never follow symlinks or
// block on a FIFO, and bound a forged reply before decoding it.
func readReply(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	const limit = 2 * bounded.MaxOutput
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, ErrUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return nil, ErrUnavailable
	}
	return data, nil
}
