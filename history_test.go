package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testJournal(t *testing.T, home string) *journal {
	t.Helper()
	j, err := startJournal(home, "/private/repo", "codex", testScope)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { j.file.Close() })
	return j
}

func readSessions(t *testing.T, home string) activityReport {
	t.Helper()
	r, err := readActivity(home, time.Now().Add(-time.Hour), false)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestLegacyActivity(t *testing.T) {
	home := t.TempDir()
	j := testJournal(t, home)
	if err := j.close(false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(j.file.Name())
	if err != nil || strings.Contains(string(data), `"demo"`) {
		t.Fatal(err, string(data))
	}
	// Older versions wrote a boolean in the start record for every session.
	for _, value := range []string{"true", "false"} {
		legacy := strings.Replace(string(data), `"session":{`, `"session":{"demo":`+value+`,`, 1)
		if err := os.WriteFile(j.file.Name(), []byte(legacy), 0600); err != nil {
			t.Fatal(err)
		}
		want := 1
		if value == "true" {
			want = 0
		}
		if r := readSessions(t, home); len(r.Sessions) != want || r.Unreadable != 0 {
			t.Fatal(value, r)
		}
		if got, err := os.ReadFile(j.file.Name()); err != nil || string(got) != legacy {
			t.Fatal("reading activity modified a legacy journal", err)
		}
	}
}

func TestSessionHistory(t *testing.T) {
	home := t.TempDir()
	j := testJournal(t, home)
	b := broker{testScope, fixtureRead}
	for _, line := range []string{
		"ecs list-clusters", "ecs describe-services --cluster demo --services api",
		"ecs service-status --cluster demo",
		"ecs list-services --cluster SECRET", "ecs update-service --cluster demo --service SECRET",
		"SECRET PRIVATE", "ecs describe-services --cluster demo", "ec2 describe-instances",
	} {
		b.tracked(strings.Fields(line), j)
	}
	if err := j.close(false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(j.file.Name())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SECRET", "PRIVATE", "--", "000000000000", "api", "runningCount", "/private", "arn:", "FAILED"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("logged %s in %s", secret, data)
		}
	}
	r := readSessions(t, home)
	if len(r.Sessions) != 1 || r.Unreadable != 0 {
		t.Fatal(r)
	}
	s := r.Sessions[0]
	if s.State != "closed" || s.Services != 2 || s.Reads != 3 || s.Invalid != 1 || s.Blocked != 3 || s.Failed != 1 || s.Agent != "codex" {
		t.Fatal(s)
	}
	for _, word := range []string{"blocked (policy)", "ecs update-service", "invalid input", "eu-central-1", "2 service rows returned"} {
		if !strings.Contains(r.text(), word) {
			t.Error(word, r.text())
		}
	}
	js, err := json.Marshal(r)
	if err != nil || !strings.Contains(string(js), `"agent":"codex"`) || strings.Contains(string(js), `"demo"`) {
		t.Fatal(err, string(js))
	}
	empty, err := readActivity(home, time.Now().Add(time.Hour), false)
	if err != nil || len(empty.Sessions) != 0 {
		t.Fatal(empty, err)
	}
	c := newConsole(home, "/private/repo", testScope, false)
	press(c, "ah")
	if c.work == nil {
		t.Fatal("no loader")
	}
	c.finish(c.work(context.Background()))
	if c.page != savedActivity || !strings.Contains(render(t, c, 80, 30), "ecs update-service") {
		t.Fatal(c.lines)
	}
	press(c, "t")
	c.finish(c.work(context.Background()))
	if !c.timeline || !strings.Contains(render(t, c, 80, 30), "Events · UTC") {
		t.Fatal(c.lines)
	}
	press(c, "\x1b")
	if c.page != history {
		t.Fatal(c.page)
	}
}

func TestJournalOrderingAndFailure(t *testing.T) {
	home := t.TempDir()
	j := testJournal(t, home)
	calls := 0
	b := broker{testScope, func(args ...string) ([]byte, error) {
		calls++
		data, err := os.ReadFile(j.file.Name())
		if err != nil || !strings.Contains(string(data), `"kind":"allow"`) || strings.Contains(string(data), `"kind":"ok"`) {
			t.Fatal(string(data), err)
		}
		if args[0] == "ecs" {
			j.file.Close()
		} // Outcome cannot be persisted.
		return fixtureRead(args...)
	}}
	read := []string{"ecs", "list-clusters"}
	for range 2 {
		if data, err := b.tracked(read, j); data != nil || !errors.Is(err, errHistory) {
			t.Fatal(err, string(data))
		}
	}
	if calls != 2 || !errors.Is(j.close(false), errHistory) {
		t.Fatal("continued after recording failed", calls)
	}
	r := readSessions(t, home)
	if len(r.Sessions) != 1 || r.Sessions[0].State != "interrupted" || !strings.Contains(r.text(), "unconfirmed") || r.Sessions[0].Reads != 0 {
		t.Fatal(r)
	}
	j = testJournal(t, home)
	j.file.Close()
	if _, err := b.tracked(read, j); !errors.Is(err, errHistory) || calls != 2 {
		t.Fatal(err, calls)
	}
}

func TestJournalPrivacyAndMalformedInput(t *testing.T) {
	home := t.TempDir()
	dir, err := historyDir(home, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{settingsDir(home), dir} {
		if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0700 {
			t.Fatal(st, err)
		}
	}
	j := testJournal(t, home)
	if st, err := j.file.Stat(); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal(st, err)
	}
	if err := j.decision([]string{"ecs", "list-clusters"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := j.outcome([]byte(`{"_permitOmitted":["Secret"],"v":"SECRET"}`), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := j.file.WriteString(`{"kind":"SECRET`); err != nil {
		t.Fatal(err)
	}
	j.file.Close()
	if err = os.Symlink(j.file.Name(), filepath.Join(dir, "session-1.jsonl")); err != nil {
		t.Fatal(err)
	}
	r := readSessions(t, home)
	if len(r.Sessions) != 1 || r.Unreadable != 1 || r.Sessions[0].State != "incomplete" || r.Sessions[0].Partial != 1 || strings.Contains(r.text(), "SECRET") {
		t.Fatal(r)
	}
	if err = os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := startJournal(home, "/repo", "sh", testScope); !errors.Is(err, errHistory) {
		t.Fatal(err)
	}
	if _, err := readActivity(home, time.Time{}, false); !errors.Is(err, errHistory) {
		t.Fatal(err)
	}
}

func TestRetentionAndConcurrentWriters(t *testing.T) {
	home := t.TempDir()
	active := testJournal(t, home)
	if err := active.decision([]string{"ecs", "list-clusters"}, nil); err != nil {
		t.Fatal(err)
	}
	r := readSessions(t, home)
	if len(r.Sessions) != 1 || r.Sessions[0].State != "active" || !strings.Contains(r.text(), "pending") {
		t.Fatal(r)
	}
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			j, err := startJournal(home, "/repo", "sh", testScope)
			if err != nil {
				t.Error(err)
				return
			}
			if err = j.close(false); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if r = readSessions(t, home); len(r.Sessions) != 7 || r.Unreadable > 0 {
		t.Fatal(r)
	}
	dir := filepath.Dir(active.file.Name())
	if err := pruneHistory(dir, time.Time{}, 0); err != nil {
		t.Fatal(err)
	}
	if len(readSessions(t, home).Sessions) != 1 {
		t.Fatal("retention removed active session or kept expired sessions")
	}
	active.file.Close()
	if err := pruneHistory(dir, time.Now().Add(time.Hour), 1<<30); err != nil {
		t.Fatal(err)
	}
	if r = readSessions(t, home); len(r.Sessions) != 0 {
		t.Fatal(r)
	}
}
