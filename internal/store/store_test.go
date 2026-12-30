package store

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/request"
	"github.com/glutamate-dev/permit/internal/tofu"
)

func open(t *testing.T) Store {
	t.Helper()
	s := Store{t.TempDir()}
	if err := s.Create(); err != nil {
		t.Fatal(err)
	}
	return s
}

func stop(task string) request.Request {
	return request.Request{Kind: request.Command, Status: request.Waiting, Agent: "claude", Profile: "demo", Region: "eu-central-1", Args: []string{"ecs", "stop-task", "--task=" + task}}
}

func TestSettingsFailClosed(t *testing.T) {
	s := open(t)
	if set, err := s.Settings(); err != nil || len(set.Profiles) != 0 {
		t.Fatal(set, err)
	}
	demo := aws.Profile{Name: "demo", Account: "123456789012", Region: "eu-central-1"}
	if err := s.Update(func(set *Settings) error { set.Profiles = append(set.Profiles, demo); return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(set *Settings) error { set.Profiles = append(set.Profiles, demo); return nil }); err == nil {
		t.Error("saved one profile twice")
	}
	if set, err := s.Settings(); err != nil || len(set.Profiles) != 1 {
		t.Error(set, err)
	}
	path := s.path("settings.json")
	good, _ := os.ReadFile(path)
	for name, damage := range map[string]func(){
		"half":    func() { os.WriteFile(path, good[:20], 0600) },
		"unknown": func() { os.WriteFile(path, []byte(`{"Profiles":[],"Everything":true}`), 0600) },
		"allowed change": func() {
			os.WriteFile(path, []byte(`{"Profiles":[],"Allow":["ecs stop-task"]}`), 0600)
		},
		"readable for others": func() { os.WriteFile(path, good, 0600); os.Chmod(path, 0644) },
		"link": func() {
			os.Remove(path)
			os.WriteFile(s.path("other"), good, 0600)
			os.Symlink(s.path("other"), path)
		},
	} {
		damage()
		if set, err := s.Settings(); err != aws.ErrSettings || len(set.Profiles) != 0 {
			t.Error(name, set, err)
		}
		os.Remove(path)
	}
	os.Chmod(Dir(s.Home), 0755)
	if _, err := s.Settings(); err == nil {
		t.Error("used a directory that others can read")
	}
}

// Of many attempts to approve one request, only one may run it.
func TestMoveOnce(t *testing.T) {
	s := open(t)
	r, err := s.Add(stop("a"))
	if err != nil {
		t.Fatal(err)
	}
	var won atomic.Int32
	var all sync.WaitGroup
	for range 20 {
		all.Add(1)
		go func() {
			defer all.Done()
			if _, err := s.Move(r.ID, request.Waiting, func(r *request.Request) { r.Status = request.Running }); err == nil {
				won.Add(1)
			}
		}()
	}
	all.Wait()
	if won.Load() != 1 {
		t.Error(won.Load(), "approvals")
	}
}

func TestExpiredRequestsNeverRun(t *testing.T) {
	s := open(t)
	r, _ := s.Add(stop("a"))
	r.Created = r.Created.Add(-request.Lifetime - time.Minute)
	if err := s.write(file(r.ID), r); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Move(r.ID, request.Waiting, func(*request.Request) { t.Error("moved") }); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Error(err)
	}
	if waiting, err := s.Waiting(); err != nil || len(waiting) != 0 {
		t.Error(waiting, err)
	}
}

func TestAdd(t *testing.T) {
	s := open(t)
	first, err := s.Add(stop("a"))
	if err != nil {
		t.Fatal(err)
	}
	if again, err := s.Add(stop("a")); err != nil || again.ID != first.ID {
		t.Error("a second request for the same", again.ID, err)
	}
	if other, err := s.Add(stop("b")); err != nil || other.ID == first.ID {
		t.Error(other.ID, err)
	}
	if _, err := s.Add(request.Request{Kind: request.Allow, Status: request.Waiting, Names: []string{"ecs stop-task"}}); err == nil {
		t.Error("saved a request that is not possible")
	}
	for i := range maxWaiting {
		s.Add(stop(strings.Repeat("c", i+1)))
	}
	if waiting, _ := s.Waiting(); len(waiting) != maxWaiting || waiting[0].ID != first.ID {
		t.Error(len(waiting))
	}
	if _, err := s.Add(stop("z")); err == nil {
		t.Error("no limit")
	}
	for _, id := range []string{"", "ap-", "../settings", "ap-aaaaaaaa"} {
		if _, err := s.Request(id); err == nil {
			t.Error(id)
		}
	}
	// A file under another name is not that request.
	data, _ := os.ReadFile(s.path(file(first.ID)))
	os.WriteFile(s.path(file("ap-aaaaaaaa")), data, 0600)
	if _, err := s.Request("ap-aaaaaaaa"); err == nil {
		t.Error("accepted a copied request")
	}
}

func TestTidy(t *testing.T) {
	s := open(t)
	started := time.Now()
	place := request.Place{Root: "/x", Target: tofu.Target{Dir: "infra", Workspace: "default", Lock: strings.Repeat("0", 64), Backend: tofu.Backend{Type: "local", Config: map[string]any{"path": "/x/infra/terraform.tfstate"}}}}
	old := time.Now().Add(-10 * 24 * time.Hour)
	add := func(status request.Status, run string, created time.Time) string {
		t.Helper()
		r, err := s.Add(request.Request{Kind: request.Plan, Status: request.Planning, Profile: "demo", Changes: &request.Changes{Place: place}})
		if err != nil {
			t.Fatal(err)
		}
		r.Status, r.Created, r.Updated = status, created, created
		r.Changes.Run, r.Changes.Files, r.Changes.Key, r.Changes.Digest = run, "x", make([]byte, 32), "y"
		if err := s.write(file(r.ID), r); err != nil {
			t.Fatal(err)
		}
		if run != "" {
			dir := filepath.Join(s.Runs(), run)
			os.Mkdir(dir, 0700)
			os.Chtimes(dir, old, old)
		}
		return r.ID
	}
	interrupted := add(request.Planning, "", started.Add(-time.Minute))
	current := add(request.Planning, "", started.Add(time.Minute))
	add(request.Waiting, "1", time.Now())
	add(request.Waiting, "2", old)
	unclear := add(request.Unclear, "3", old)
	forgotten := add(request.Done, "", old)
	os.Mkdir(filepath.Join(s.Runs(), "4"), 0700) // just being made
	if err := s.Tidy(started.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if r, _ := s.Request(interrupted); r.Status != request.Failed {
		t.Error(r.Status)
	}
	if r, _ := s.Request(current); r.Status != request.Planning {
		t.Error(r.Status)
	}
	if _, err := s.Request(forgotten); err == nil {
		t.Error("kept an old request")
	}
	// It can hold the only record of the state.
	if _, err := s.Request(unclear); err != nil {
		t.Error(err)
	}
	left := ""
	entries, _ := os.ReadDir(s.Runs())
	for _, e := range entries {
		left += e.Name()
	}
	if left != "134" {
		t.Error("copies", left)
	}
}

func TestHistory(t *testing.T) {
	s := open(t)
	for _, kind := range []string{"read", "refused"} {
		if err := s.Record(Event{Kind: kind, Agent: "claude", Command: "ecs list-clusters"}); err != nil {
			t.Fatal(err)
		}
	}
	month := s.path("history/" + time.Now().UTC().Format("2006-01") + ".jsonl")
	f, _ := os.OpenFile(month, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("half a li\n")
	f.Close()
	os.WriteFile(s.path("history/2001-01.jsonl"), []byte("{}\n"), 0600)
	events, damaged, err := s.Events(time.Now().Add(-time.Hour))
	if err != nil || damaged != 1 || len(events) != 2 || events[1].Kind != "refused" || events[0].At.IsZero() {
		t.Error(events, damaged, err)
	}
	if err := s.prune(); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(s.path("history/2001-01.jsonl")); err == nil {
		t.Error("kept an old month")
	}
	os.Chmod(month, 0400)
	if s.Record(Event{Kind: "read"}) != ErrHistory {
		t.Error("lost an event")
	}
}
