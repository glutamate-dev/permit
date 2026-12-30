package audit

import (
	"crypto/sha256"
	"encoding/binary"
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
	shared       bool // several short commands append to one file
}

type SessionInfo struct {
	Provider  string     `json:"provider,omitempty"`
	Agent     string     `json:"agent"`
	Project   string     `json:"project"`
	Account   string     `json:"accountSuffix,omitempty"`
	Region    string     `json:"region,omitempty"`
	Effective *Effective `json:"effective,omitempty"`
}

var ErrHistory = errors.New("Permit stopped · cannot record activity. Check free space and permissions in ~/Library/Application Support/Permit/v2")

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
	j := &Journal{File: f, effective: info.Effective, notify: info.Provider == "session"}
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

// OpenDirect returns the shared history of short commands outside a session.
// Commands with the same folder, day, caller and rules use one file, so its
// first line holds for all of them. A read lock marks a running command.
func OpenDirect(home, cwd string, info SessionInfo) (*Journal, error) {
	dir, err := Dir(home, true)
	if err != nil {
		return nil, err
	}
	info.Provider, info.Project, info.Effective = "direct", filepath.Base(cwd), info.Effective.clone()
	if !aws.NamePattern.MatchString(info.Project) {
		info.Project = "checkout"
	}
	if info.Effective == nil {
		return nil, ErrHistory
	}
	key := fmt.Sprintf("%q", []string{cwd, time.Now().UTC().Format(time.DateOnly), info.Agent, info.Account, info.Region, info.Effective.Digest})
	sum := sha256.Sum256([]byte(key))
	path := filepath.Join(dir, fmt.Sprintf("session-%d.jsonl", binary.BigEndian.Uint64(sum[:8])))
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if err := PruneHistory(dir, time.Now().Add(-Lifetime), 1<<30); err != nil {
			return nil, err
		}
		if err := createShared(dir, path, info); err != nil {
			return nil, ErrHistory
		}
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrHistory
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_SH) != nil {
		f.Close()
		return nil, ErrHistory
	}
	return &Journal{File: f, effective: info.Effective, shared: true}, nil
}

// createShared publishes the file together with its first line. Another
// command may win the race, which is equally good.
func createShared(dir, path string, info SessionInfo) error {
	f, err := os.CreateTemp(dir, "direct-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := (&Journal{File: f}).Append(Event{Kind: "start", Session: &info}); err != nil {
		return err
	}
	if err := os.Link(f.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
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
	if j.shared {
		return j.File.Close()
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
