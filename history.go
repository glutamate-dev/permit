package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"syscall"
	"time"
)

// One host-written file per native session inside the protected settings
// directory. The writer holds an advisory lock until the session ends.
// Each broker is serial, so an allowed decision has at most one pending result.
type journal struct {
	file *os.File
	err  error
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
}

var errHistory = errors.New("Permit stopped · cannot record activity. Check free space and permissions in ~/Library/Application Support/Permit")
var journalName = regexp.MustCompile(`^session-[0-9]+\.jsonl$`)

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
	for _, entry := range entries {
		if !journalName.MatchString(entry.Name()) || !entry.Type().IsRegular() {
			continue
		}
		st, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return errHistory
		}
		files = append(files, st)
	}
	slices.SortFunc(files, func(a, b os.FileInfo) int { return b.ModTime().Compare(a.ModTime()) })
	for _, st := range files {
		budget -= st.Size()
		if budget >= 0 && !st.ModTime().Before(cutoff) {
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
				err = os.Remove(path)
			}
		}
		f.Close()
		if err != nil && !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, os.ErrNotExist) {
			return errHistory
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
	if err = pruneHistory(dir, time.Now().Add(-30*24*time.Hour), 1<<30); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(dir, "session-*.jsonl")
	if err != nil {
		return nil, errHistory
	}
	j := &journal{file: f}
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
