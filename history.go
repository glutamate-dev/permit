package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"syscall"
	"time"
)

// One host-written file per native session inside the protected settings
// directory. The writer holds an advisory lock until the session ends.
// The serial request handler and the independent approval worker serialize
// their appends. Only one ordinary read can have a pending result.
type journal struct {
	mu           sync.Mutex
	file         *os.File
	err          error
	notify       bool
	noticeOffset int64
}

type sessionInfo struct {
	Provider string `json:"provider,omitempty"`
	Agent    string `json:"agent"`
	Project  string `json:"project"`
	Account  string `json:"accountSuffix,omitempty"`
	Region   string `json:"region,omitempty"`
	// Read older journals without counting synthetic activity as live reads.
	LegacyDemo bool `json:"demo,omitempty"`
}

type event struct {
	At       time.Time    `json:"at"`
	Kind     string       `json:"kind"`
	Session  *sessionInfo `json:"session,omitempty"`
	Action   string       `json:"action,omitempty"`
	Partial  bool         `json:"partial,omitempty"`
	Services int          `json:"services,omitempty"`
	Change   *changeAudit `json:"change,omitempty"`
	Git      *gitAudit    `json:"git,omitempty"`
}

// Branches come from the grant's patterns and hashes from the host. Commit
// messages, authors and file names stay out of history.
type gitAudit struct {
	Branch  string `json:"branch"`
	Commit  string `json:"commit,omitempty"`
	Commits int    `json:"commits,omitempty"`
}

func (a gitAudit) valid() bool {
	return validBranch(a.Branch) && (a.Commit == "" || gitHash.MatchString(a.Commit)) && a.Commits >= 0 && a.Commits <= maxGitCommits
}

var errHistory = errors.New("Permit stopped · cannot record activity. Check free space and permissions in ~/Library/Application Support/Permit")
var journalName = regexp.MustCompile(`^session-[0-9]+\.jsonl$`)
var recoveryName = regexp.MustCompile(`^(session-[0-9]+\.jsonl)\.(cs-[a-z2-7]{16})\.json$`)

const historyLifetime = 30 * 24 * time.Hour

func historyDir(home string, create bool) (string, error) {
	base := settingsDir(home)
	dir := filepath.Join(base, "history")
	for _, path := range []string{base, dir} {
		if create {
			if err := os.MkdirAll(path, 0700); err != nil {
				return "", errHistory
			}
		}
		st, err := os.Lstat(path)
		if !create && errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
			return "", errHistory
		}
	}
	return dir, nil
}

func openJournal(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		f.Close()
		return nil, errHistory
	}
	return f, nil
}

// Retire only closed session files. A separate lock per writer keeps a
// long-running idle session safe while other agents start and finish.
func pruneHistory(dir string, cutoff time.Time, budget int64) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return errHistory
	}
	var files []os.FileInfo
	attachments := map[string][]os.FileInfo{}
	for _, entry := range entries {
		match := recoveryName.FindStringSubmatch(entry.Name())
		if !entry.Type().IsRegular() || match == nil && !journalName.MatchString(entry.Name()) {
			continue
		}
		st, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return errHistory
		}
		if match != nil {
			attachments[match[1]] = append(attachments[match[1]], st)
		} else {
			files = append(files, st)
		}
	}
	slices.SortFunc(files, func(a, b os.FileInfo) int { return b.ModTime().Compare(a.ModTime()) })
	for _, st := range files {
		budget -= st.Size()
		records := attachments[st.Name()]
		delete(attachments, st.Name())
		for _, record := range records {
			budget -= record.Size()
		}
		if budget >= 0 && !st.ModTime().Before(cutoff) {
			for _, record := range records {
				if record.ModTime().Before(cutoff) {
					if err := retireRecovery(dir, record); err != nil && !errors.Is(err, syscall.EWOULDBLOCK) {
						return errHistory
					}
				}
			}
			continue
		}
		path := filepath.Join(dir, st.Name())
		f, err := openJournal(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return errHistory
		}
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			// A writer may have appended a result since the directory scan.
			if now, e := f.Stat(); e == nil && os.SameFile(st, now) && now.ModTime().Equal(st.ModTime()) {
				for _, record := range records {
					if err = retireRecovery(dir, record); err != nil {
						break
					}
				}
				if err == nil {
					err = os.Remove(path)
				}
			}
		}
		f.Close()
		if err != nil && !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, os.ErrNotExist) {
			return errHistory
		}
	}
	for name, records := range attachments {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			continue
		}
		for _, record := range records {
			if err := retireRecovery(dir, record); err != nil && !errors.Is(err, syscall.EWOULDBLOCK) {
				return errHistory
			}
		}
	}
	return nil
}

func startJournal(home, cwd, agent string, s scope) (*journal, error) {
	return openSessionJournal(home, cwd, sessionInfo{Agent: agent, Account: s.Account[8:], Region: s.Region})
}

func openSessionJournal(home, cwd string, info sessionInfo) (*journal, error) {
	dir, err := historyDir(home, true)
	if err != nil {
		return nil, err
	}
	if err = pruneHistory(dir, time.Now().Add(-historyLifetime), 1<<30); err != nil {
		return nil, err
	}
	// A separate host terminal can append reviewed recovery events even
	// while the broker is active. Each record is one append-only write.
	path := filepath.Join(dir, fmt.Sprintf("session-%d.jsonl", rand.Uint64()))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		return nil, errHistory
	}
	j := &journal{file: f, notify: info.Provider == "changes"}
	project := filepath.Base(cwd)
	if !namePattern.MatchString(project) {
		project = "checkout"
	}
	info.Project = project
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil || j.append(event{Kind: "start", Session: &info}) != nil {
		f.Close()
		return nil, errHistory
	}
	return j, nil
}

func (j *journal) append(e event) error {
	// Doctor checks and tests can run without a journal.
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.err != nil {
		return j.err
	}
	e.At = time.Now().UTC()
	entry, err := os.Lstat(j.file.Name())
	current, statErr := j.file.Stat()
	if err != nil || statErr != nil || !os.SameFile(entry, current) || entry.Mode().Perm()&0077 != 0 ||
		json.NewEncoder(j.file).Encode(e) != nil || j.file.Sync() != nil {
		j.err = errHistory
	}
	return j.err
}

func (j *journal) close(failed bool) error {
	if j == nil {
		return nil
	}
	kind := "end"
	if failed {
		kind = "error"
	}
	err := j.append(event{Kind: kind})
	if j.file.Close() != nil {
		return errHistory
	}
	return err
}

func (j *journal) decision(args []string, err error) error {
	kind := "allow"
	if err != nil {
		kind = requestCode(err)
	}
	return j.append(event{Kind: kind, Action: actionName(args)})
}

func (j *journal) pushed(r *gitPushReply, err error) ([]byte, error) {
	e := event{Kind: "ok"}
	if errors.Is(err, errGitUnconfirmed) {
		e.Kind = "unconfirmed"
	} else if err != nil {
		e.Kind = "failed"
	} else if r.Changed {
		e.Git = &gitAudit{r.Branch, r.New, r.Commits}
	}
	if writeErr := j.append(e); writeErr != nil {
		return nil, writeErr
	}
	if err != nil {
		return nil, err
	}
	return json.Marshal(r)
}

func (j *journal) outcome(data []byte, err error) ([]byte, error) {
	if j == nil {
		return data, err
	}
	e := event{Kind: "ok"}
	if err != nil {
		e.Kind = "failed"
	} else {
		// Count only returned service rows. Do not retain response values.
		var v struct {
			Services  []json.RawMessage `json:"services"`
			Unknown   []json.RawMessage `json:"unknown"`
			Truncated bool              `json:"_permitTruncated"`
			Omitted   []string          `json:"_permitOmitted"`
		}
		if bytes.Contains(data, []byte(`"services"`)) || bytes.Contains(data, []byte(`"_permit`)) {
			if json.Unmarshal(data, &v) == nil {
				e.Services = len(v.Services)
				e.Partial = v.Truncated || len(v.Omitted) > 0 || len(v.Unknown) > 0
			}
		}
	}
	if writeErr := j.append(e); writeErr != nil {
		return nil, writeErr
	}
	return data, err
}
