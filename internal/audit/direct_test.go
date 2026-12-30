package audit

import (
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/aws/commands"
)

// Many short commands at once share one readable file.
func TestDirectHistoryIsShared(t *testing.T) {
	home := t.TempDir()
	open := func(cwd string) *Journal {
		j, err := OpenDirect(home, cwd, SessionInfo{Agent: "person", Effective: Evidence(aws.DirectRules())})
		if err != nil {
			t.Error(err)
		}
		return j
	}
	read, _ := commands.Lookup([]string{"ec2", "describe-instances"})
	change, _ := commands.Lookup([]string{"ecs", "stop-task"})
	var wait sync.WaitGroup
	for i := range 40 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			c := read
			if i%4 == 0 {
				c = change
			}
			j := open("/work/demo")
			trace, err := j.Begin(aws.DirectDecision(c, nil), nil)
			if err != nil {
				t.Error(err)
				return
			}
			if trace.Call(aws.DirectAction(c), func() error { return nil }) != nil || trace.Finish(Outcome{Status: "ok"}) != nil || j.Close(false) != nil {
				t.Error("not recorded")
			}
		}()
	}
	wait.Wait()
	open("/work/other").Close(false)
	r, err := ReadActivity(home, time.Now().Add(-time.Hour), false)
	if err != nil || r.Unreadable != 0 || len(r.Sessions) != 2 {
		t.Fatal(r, err)
	}
	s := r.Sessions[0]
	if s.Project != "demo" {
		s = r.Sessions[1]
	}
	if s.Reads != 30 || s.Writes != 10 || s.State != "recorded" || len(s.Incomplete) != 0 {
		t.Error(s)
	}
	if text := r.Text(); !strings.Contains(text, "Terminal · demo · own login · recorded") || !strings.Contains(text, "10 writes accepted") {
		t.Error(text)
	}
	dir, _ := Dir(home, false)
	if files, err := os.ReadDir(dir); err != nil || len(files) != 2 {
		t.Error("left files behind", files, err)
	}
	// A command that still runs is active. One that vanished is unconfirmed.
	j := open("/work/demo")
	if _, err := j.Begin(aws.DirectDecision(change, nil), nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"active", "recorded"} {
		r, _ := ReadActivity(home, time.Now().Add(-time.Hour), false)
		found := false
		for _, s := range r.Sessions {
			found = found || s.Project == "demo" && s.State == want && len(s.Incomplete) == 1
		}
		if !found {
			t.Error("expected", want, r.Text())
		}
		j.Close(false)
	}
}
