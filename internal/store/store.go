// Package store keeps settings, requests and history in ~/.permit/state. The
// sandboxes of agents hide this directory.
package store

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/request"
)

const (
	maxFile    = 32 << 20
	maxWaiting = 20
	keep       = 7 * 24 * time.Hour // for answered requests
)

type Store struct{ Home string }

// Settings is everything that a person can customize.
type Settings struct {
	aws.Settings
	Places []request.Place `json:",omitempty"`
}

func Root(home string) string { return filepath.Join(home, ".permit") }

// Bin holds the programs that stand first on PATH.
func Bin(home string) string { return filepath.Join(Root(home), "bin") }

// Dir is private. Agents can neither read nor write it.
func Dir(home string) string { return filepath.Join(Root(home), "state") }

func (s Store) path(name string) string { return filepath.Join(Dir(s.Home), name) }

// Runs holds the private copies of OpenTofu configurations.
func (s Store) Runs() string { return s.path("runs") }

func (s Store) Create() error {
	for _, dir := range []string{Root(s.Home), Dir(s.Home), s.path("requests"), s.Runs(), s.path("history")} {
		if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	return s.check()
}

func (s Store) check() error {
	st, err := os.Lstat(Dir(s.Home))
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return errors.New("expected a private directory at " + Dir(s.Home))
	}
	return nil
}

// locked serializes the helper and the person's terminal.
func (s Store) locked(do func() error) error {
	if err := s.check(); err != nil {
		return err
	}
	f, err := os.OpenFile(s.path("lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	return do()
}

func (s Store) read(name string, target any) error {
	f, err := os.OpenFile(s.path(name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > maxFile {
		return errors.New("expected a private file at " + s.path(name))
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile))
	if err != nil {
		return err
	}
	if bounded.DecodeJSON(data, target) != nil {
		return errors.New("cannot read " + s.path(name))
	}
	return nil
}

// write replaces a file in one step, so that a reader never sees half of it.
func (s Store) write(name string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	if len(data) > maxFile {
		return errors.New("this is too large to keep for a review")
	}
	tmp, err := os.CreateTemp(Dir(s.Home), "new-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(data, '\n'))
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path(name))
}

// Settings returns an error if the file is damaged, never a guess.
func (s Store) Settings() (Settings, error) {
	var out Settings
	if s.check() != nil {
		return out, aws.ErrSettings
	}
	if err := s.read("settings.json", &out); errors.Is(err, os.ErrNotExist) {
		return Settings{}, nil
	} else if err != nil || !out.Valid() {
		return Settings{}, aws.ErrSettings
	}
	return out, nil
}

func (s Store) Update(change func(*Settings) error) error {
	return s.locked(func() error {
		set, err := s.Settings()
		if err != nil {
			return err
		}
		if err := change(&set); err != nil {
			return err
		}
		if !set.Valid() {
			return errors.New("these settings do not fit together")
		}
		return s.write("settings.json", set)
	})
}

// Place returns the approved state of an OpenTofu directory.
func (s Settings) Place(root, dir string) (request.Place, bool) {
	i := slices.IndexFunc(s.Places, func(p request.Place) bool { return p.Root == root && p.Target.Dir == dir })
	if i < 0 {
		return request.Place{}, false
	}
	return s.Places[i], true
}

func (s *Settings) SetPlace(p request.Place) {
	s.Places = append(slices.DeleteFunc(s.Places, func(q request.Place) bool { return p.Root == q.Root && p.Target.Dir == q.Target.Dir }), p)
}

// Add stores a new request, or returns the same one if it already waits.
func (s Store) Add(r request.Request) (request.Request, error) {
	return s.Submit(r, nil)
}

// Submit calls before once, under the lock, before a new request becomes
// visible. A failed history write must not leave an approvable request.
func (s Store) Submit(r request.Request, before func(request.Request) error) (request.Request, error) {
	err := s.locked(func() error {
		all, err := s.requests()
		if err != nil {
			return err
		}
		waiting := 0
		for _, other := range all {
			if now := other.Now(time.Now()); now == request.Waiting || now == request.Planning {
				if waiting++; other.Same(r) {
					r = other
					return nil
				}
			}
		}
		if waiting >= maxWaiting {
			return policy.Denied("Too many requests are waiting already. The person has to answer some of them first")
		}
		r.ID = "ap-" + strings.ToLower(rand.Text()[:8])
		r.Created = time.Now().UTC()
		r.Updated = r.Created
		if !r.Valid() {
			return errors.New("invalid request")
		}
		if before != nil {
			if err := before(r); err != nil {
				return err
			}
		}
		return s.write(file(r.ID), r)
	})
	return r, err
}

func file(id string) string { return filepath.Join("requests", id+".json") }

func (s Store) Request(id string) (request.Request, error) {
	var r request.Request
	if !request.ID.MatchString(id) {
		return r, policy.UsageError("Expected an ID such as ap-abcdefgh")
	}
	if err := s.read(file(id), &r); errors.Is(err, os.ErrNotExist) {
		return r, policy.UsageError("There is no request " + id)
	} else if err != nil || r.ID != id || !r.Valid() {
		return request.Request{}, errors.New("cannot read the request " + id)
	}
	return r, nil
}

// Move changes a request only if it still has the expected status. This is
// what makes an approval work once.
func (s Store) Move(id string, from request.Status, change func(*request.Request)) (request.Request, error) {
	return s.MoveIf(id, from, func(r *request.Request) error {
		change(r)
		return nil
	})
}

// MoveIf also lets the caller check the private record under the same lock.
func (s Store) MoveIf(id string, from request.Status, change func(*request.Request) error) (request.Request, error) {
	var r request.Request
	err := s.locked(func() (err error) {
		if r, err = s.Request(id); err != nil {
			return err
		}
		if now := r.Now(time.Now()); now != from {
			return errors.New("the request " + id + " is already " + string(now))
		}
		if err := change(&r); err != nil {
			return err
		}
		r.Updated = time.Now().UTC()
		if !r.Valid() {
			return errors.New("invalid request")
		}
		return s.write(file(id), r)
	})
	return r, err
}

// Waiting lists what a person has to answer, oldest first.
func (s Store) Waiting() ([]request.Request, error) {
	all, err := s.requests()
	return slices.DeleteFunc(all, func(r request.Request) bool { return r.Now(time.Now()) != request.Waiting }), err
}

// Pending includes plans in preparation and requests already being carried out.
func (s Store) Pending() ([]request.Request, error) {
	all, err := s.requests()
	return slices.DeleteFunc(all, func(r request.Request) bool { return r.Now(time.Now()).Over() }), err
}

func (s Store) requests() ([]request.Request, error) {
	entries, err := os.ReadDir(s.path("requests"))
	if err != nil {
		return nil, err
	}
	var all []request.Request
	for _, e := range entries {
		id, _ := strings.CutSuffix(e.Name(), ".json")
		if r, err := s.Request(id); err == nil {
			all = append(all, r)
		}
	}
	slices.SortFunc(all, func(a, b request.Request) int { return a.Created.Compare(b.Created) })
	return all, nil
}

// Tidy ends the plans of an earlier helper and removes old files. The copy of
// an unclear apply stays, since it can hold the only record of the state.
func (s Store) Tidy(started time.Time) error {
	return s.locked(func() error {
		all, err := s.requests()
		if err != nil {
			return err
		}
		used := map[string]bool{}
		for _, r := range all {
			now := r.Now(time.Now())
			if now == request.Planning && r.Created.Before(started) {
				r.Status, r.Answer, r.Updated = request.Failed, "Permit restarted while it was planning. Run permit plan again", time.Now().UTC()
				if err := s.write(file(r.ID), r); err != nil {
					return err
				}
				now = r.Status
			}
			run := ""
			if r.Changes != nil {
				run = r.Changes.Run
			}
			if run != "" && (!now.Over() || now == request.Unclear) {
				used[run] = true
			} else if now.Over() && time.Since(r.Created) > keep {
				os.Remove(s.path(file(r.ID)))
			}
		}
		runs, err := os.ReadDir(s.Runs())
		if err != nil {
			return err
		}
		for _, run := range runs {
			// A plan that is being made has no request with its name yet.
			if info, err := run.Info(); err == nil && !used[run.Name()] && (info.ModTime().Before(started) || time.Since(info.ModTime()) > time.Hour) {
				os.RemoveAll(filepath.Join(s.Runs(), run.Name()))
			}
		}
		return s.prune()
	})
}
