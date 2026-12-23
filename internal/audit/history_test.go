package audit_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestUnsupportedActivitySchema(t *testing.T) {
	home := t.TempDir()
	j := testfixture.Journal(t, home)
	if err := j.Close(false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(j.File.Name())
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"", `"schema":999,`} {
		unknown := strings.Replace(string(data), `"schema":1,`, value, 1)
		if err := os.WriteFile(j.File.Name(), []byte(unknown), 0600); err != nil {
			t.Fatal(err)
		}
		if r := testfixture.Sessions(t, home); len(r.Sessions) != 0 || r.Unreadable != 1 {
			t.Fatal(r)
		}
		if got, err := os.ReadFile(j.File.Name()); err != nil || string(got) != unknown {
			t.Fatal("reading activity modified the journal")
		}
	}
}

func TestJournalPrivacyAndMalformedInput(t *testing.T) {
	home := t.TempDir()
	dir, err := audit.Dir(home, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{settings.Dir(home), dir} {
		if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0700 {
			t.Fatal(st, err)
		}
	}
	j := testfixture.Journal(t, home)
	if st, err := j.File.Stat(); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal(st, err)
	}
	_, d := testfixture.Scope.Compile([]string{"ecs", "list-clusters"}, "session")
	trace, err := j.Begin(d, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := trace.Finish(audit.Outcome{Status: "ok", Partial: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := j.File.WriteString(`{"kind":"SECRET`); err != nil {
		t.Fatal(err)
	}
	j.File.Close()
	if err = os.Symlink(j.File.Name(), filepath.Join(dir, "session-1.jsonl")); err != nil {
		t.Fatal(err)
	}
	r := testfixture.Sessions(t, home)
	if len(r.Sessions) != 1 || r.Unreadable != 1 || r.Sessions[0].State != "incomplete" || r.Sessions[0].Partial != 1 || strings.Contains(r.Text(), "SECRET") {
		t.Fatal(r)
	}
	if err = os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Start(home, "/repo", "sh", testfixture.Scope); !errors.Is(err, audit.ErrHistory) {
		t.Fatal(err)
	}
	if _, err := audit.ReadActivity(home, time.Time{}, false); !errors.Is(err, audit.ErrHistory) {
		t.Fatal(err)
	}
}

func TestRetentionAndConcurrentWriters(t *testing.T) {
	home := t.TempDir()
	active := testfixture.Journal(t, home)
	_, d := testfixture.Scope.Compile([]string{"ecs", "list-clusters"}, "session")
	if _, err := active.Begin(d, nil); err != nil {
		t.Fatal(err)
	}
	r := testfixture.Sessions(t, home)
	if len(r.Sessions) != 1 || r.Sessions[0].State != "active" || !strings.Contains(r.Text(), "pending") {
		t.Fatal(r)
	}
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			j, err := audit.Start(home, "/repo", "sh", testfixture.Scope)
			if err != nil {
				t.Error(err)
				return
			}
			if err = j.Close(false); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if r = testfixture.Sessions(t, home); len(r.Sessions) != 7 || r.Unreadable > 0 {
		t.Fatal(r)
	}
	dir := filepath.Dir(active.File.Name())
	if err := audit.PruneHistory(dir, time.Time{}, 0); err != nil {
		t.Fatal(err)
	}
	if len(testfixture.Sessions(t, home).Sessions) != 1 {
		t.Fatal("retention removed active session or kept expired sessions")
	}
	active.File.Close()
	if err := audit.PruneHistory(dir, time.Now().Add(time.Hour), 1<<30); err != nil {
		t.Fatal(err)
	}
	if r = testfixture.Sessions(t, home); len(r.Sessions) != 0 {
		t.Fatal(r)
	}
}
