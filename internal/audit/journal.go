package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/git"
	"github.com/glutamate-dev/permit/internal/settings"
)

// One host-written file per native session inside the protected settings
// directory. The writer holds an advisory lock until the session ends.
// The serial request handler and the independent approval worker serialize
// their appends. Request IDs link each decision, call and result.
type Journal struct {
	effective    *Effective
	mu           sync.Mutex
	File         *os.File
	Err          error
	notify       bool
	noticeOffset int64
	changed      bool // the client has not seen the latest access change
}

type SessionInfo struct {
	Provider  string     `json:"provider,omitempty"`
	Agent     string     `json:"agent"`
	Project   string     `json:"project"`
	Account   string     `json:"accountSuffix,omitempty"`
	Region    string     `json:"region,omitempty"`
	Effective *Effective `json:"effective,omitempty"`
}

// Branches come from the grant's patterns and hashes from the host. Commit
// messages, authors and file names stay out of history.
type Git struct {
	Branch  string `json:"branch"`
	Commit  string `json:"commit,omitempty"`
	Commits int    `json:"commits,omitempty"`
}

func (a Git) valid() bool {
	return git.ValidBranch(a.Branch) && (a.Commit == "" || git.Hash.MatchString(a.Commit)) && a.Commits >= 0 && a.Commits <= git.MaxCommits
}

var ErrHistory = errors.New("Permit stopped · cannot record activity. Check free space and permissions in ~/Library/Application Support/Permit/v1")

var RecoveryName = regexp.MustCompile(`^(session-[0-9]+\.jsonl)\.(cs-[a-z2-7]{16})\.json$`)

const Lifetime = 30 * 24 * time.Hour

func Dir(home string, create bool) (string, error) {
	if err := settings.CheckDir(home, create); err != nil {
		if !create && errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", ErrHistory
	}
	dir := filepath.Join(settings.Dir(home), "history")
	if create {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return "", ErrHistory
		}
	}
	st, err := os.Lstat(dir)
	if !create && errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return "", ErrHistory
	}
	return dir, nil
}

func OpenJournal(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		f.Close()
		return nil, ErrHistory
	}
	return f, nil
}

func Start(home, cwd, agent string, s aws.Scope) (*Journal, error) {
	if s.ValidateLocal() != nil {
		return nil, ErrHistory
	}
	return OpenSession(home, cwd, SessionInfo{Agent: agent, Account: s.Account[8:], Region: s.Region, Effective: Evidence(s.Rules("session"))})
}

func OpenSession(home, cwd string, info SessionInfo) (*Journal, error) {
	dir, err := Dir(home, true)
	if err != nil {
		return nil, err
	}
	if err = PruneHistory(dir, time.Now().Add(-Lifetime), 1<<30); err != nil {
		return nil, err
	}
	// A separate host terminal can append reviewed recovery events even
	// while the broker is active. Each record is one append-only write.
	path := filepath.Join(dir, fmt.Sprintf("session-%d.jsonl", rand.Uint64()))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		return nil, ErrHistory
	}
	info.Effective = info.Effective.clone()
	j := &Journal{File: f, effective: info.Effective, notify: info.Provider == "changes" || info.Provider == "session"}
	project := filepath.Base(cwd)
	if !aws.NamePattern.MatchString(project) {
		project = "checkout"
	}
	info.Project = project
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil || j.Append(Event{Kind: "start", Session: &info}) != nil {
		f.Close()
		return nil, ErrHistory
	}
	return j, nil
}

func (j *Journal) Append(e Event) error {
	if j == nil || j.File == nil {
		return ErrHistory
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.Err != nil {
		return j.Err
	}
	e.At = time.Now().UTC()
	e.Schema = Schema
	raw, encodeErr := json.Marshal(e)
	if encodeErr != nil || len(raw)+1 >= maxLine || !e.valid() {
		j.Err = ErrHistory
		return j.Err
	}
	entry, err := os.Lstat(j.File.Name())
	current, statErr := j.File.Stat()
	if err != nil || statErr != nil || !os.SameFile(entry, current) || entry.Mode().Perm()&0077 != 0 ||
		writeLine(j.File, raw) != nil || j.File.Sync() != nil {
		j.Err = ErrHistory
	}
	return j.Err
}

func (j *Journal) Close(failed bool) error {
	if j == nil {
		return nil
	}
	kind := "end"
	if failed {
		kind = "error"
	}
	err := j.Append(Event{Kind: kind})
	if j.File.Close() != nil {
		return ErrHistory
	}
	return err
}

func writeLine(f *os.File, raw []byte) error {
	_, err := f.Write(append(raw, '\n'))
	return err
}
