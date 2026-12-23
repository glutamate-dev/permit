package ipc

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/glutamate-dev/permit/internal/bounded"
)

const MaxRequest = 8192

type Handler func([]string) Reply

func (handle Handler) Serve(ctx context.Context, dir *os.Root) {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			d, err := dir.Open(".")
			if err != nil {
				return
			}
			entries, _ := d.ReadDir(-1)
			d.Close()
			for _, e := range entries {
				if ctx.Err() != nil {
					return
				}
				if e.Type().IsRegular() && RequestName.MatchString(e.Name()) {
					handle.Process(dir, e.Name())
				}
			}
		}
	}
}

func (handle Handler) Process(dir *os.Root, name string) {
	if !RequestName.MatchString(name) {
		return
	}
	f, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return
	}
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() {
		f.Close()
		return
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxRequest+1))
	f.Close()
	current, statErr := dir.Lstat(name)
	if statErr != nil || !os.SameFile(opened, current) || dir.Remove(name) != nil {
		return
	}
	var req Request
	res := Reply{Error: "invalid or expired Permit request"}
	if err == nil && len(raw) <= MaxRequest && bounded.DecodeJSON(raw, &req) == nil && len(req.Args) > 0 {
		if age := time.Since(req.Sent); age >= 0 && age < 45*time.Second {
			res = handle(req.Args)
		}
	}
	out, err := dir.OpenFile(name+".reply", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer out.Close()
	json.NewEncoder(out).Encode(res)
}
