package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/glutamate-dev/permit/internal/bounded"
)

type Handler func(context.Context, Request) (json.RawMessage, error)

const parallel = 8

var ErrRunning = errors.New("another helper is already running")

// Serve answers requests until the context ends. macOS clears old files from
// this place, so the directory can disappear and is then created again.
func Serve(ctx context.Context, dir string, handle Handler) error {
	slots := make(chan struct{}, parallel)
	for ctx.Err() == nil {
		if err := serve(ctx, dir, handle, slots); err != nil {
			return err
		}
	}
	return nil
}

func serve(ctx context.Context, dir string, handle Handler, slots chan struct{}) error {
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if !private(dir) {
		// The exchange can disappear even between Mkdir and the check.
		if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return errors.New(dir + " belongs to someone else. Permit does not use it")
	}
	lock, err := os.OpenFile(filepath.Join(dir, "helper"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return ErrRunning
	}
	root, err := os.OpenRoot(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	changed, stop := watch(dir)
	defer stop()
	tidied := time.Time{}
	for ctx.Err() == nil {
		// The lock must still be the one that clients look at.
		held, err := lock.Stat()
		seen, err2 := os.Lstat(filepath.Join(dir, "helper"))
		if err != nil || err2 != nil || !os.SameFile(held, seen) {
			return nil
		}
		d, err := root.Open(".")
		if err != nil {
			return nil
		}
		entries, _ := d.ReadDir(-1)
		d.Close()
		tidy := time.Since(tidied) > time.Minute
		for _, e := range entries {
			if tidy && e.Name() != "helper" {
				if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > 10*time.Minute {
					root.Remove(e.Name())
					continue
				}
			}
			if !e.Type().IsRegular() || !requestName.MatchString(e.Name()) {
				continue
			}
			req, err := take(root, e.Name())
			if err != nil {
				continue
			}
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return nil
			}
			name := e.Name() + ".reply"
			// The directory may be replaced while this runs.
			go func() {
				defer func() { <-slots }()
				answer(filepath.Join(dir, name), req, func() (json.RawMessage, error) { return handle(ctx, req) })
			}()
		}
		if tidy {
			tidied = time.Now()
		}
		changed()
	}
	return nil
}

// take reads a request and removes it, so that it is handled once.
func take(root *os.Root, name string) (Request, error) {
	var req Request
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return req, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return req, err
	}
	if err := root.Remove(name); err != nil {
		return req, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxRequest {
		return req, nil
	}
	raw := make([]byte, st.Size())
	n, _ := f.Read(raw)
	if bounded.DecodeJSON(raw[:n], &req) != nil {
		return Request{}, nil
	}
	return req, nil
}

func answer(path string, req Request, handle func() (json.RawMessage, error)) {
	var reply Reply
	if age := time.Since(req.Sent); len(req.Args) == 0 || age < 0 || age > expiry {
		reply.Error = "The request to Permit was damaged or too old"
	} else if data, err := handle(); err == nil {
		reply.Data = data
	} else if !errors.As(err, &reply.Problem) {
		reply.Error = err.Error()
	}
	if !reply.valid() {
		reply = Reply{Error: "Permit could not show this answer"}
	}
	data, err := json.Marshal(reply)
	if err != nil {
		return
	}
	// Rename, so that the caller never reads half of it.
	tmp, err := os.CreateTemp(filepath.Dir(path), "reply-")
	if err != nil {
		return
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); errors.Join(err, tmp.Close()) == nil {
		os.Rename(tmp.Name(), path)
	}
}
