package store

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Event is one line of history. A read keeps only the name of the command. An
// approved change keeps the command as the person saw it.
type Event struct {
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"` // read, refused, asked, planned, approved, declined, done, failed, unclear
	Agent   string    `json:"agent,omitempty"`
	Profile string    `json:"profile,omitempty"`
	Command string    `json:"command,omitempty"`
	Request string    `json:"request,omitempty"`
	Reason  string    `json:"reason,omitempty"`
}

var ErrHistory = errors.New("Permit cannot write its history, so nothing runs. Check the free space and ~/.permit/state/history")

const months = 13

// Record writes one event to the disk before it returns.
func (s Store) Record(e Event) error {
	if s.check() != nil {
		return ErrHistory
	}
	e.At = time.Now().UTC().Truncate(time.Second)
	line, err := json.Marshal(e)
	if err != nil {
		return ErrHistory
	}
	f, err := os.OpenFile(s.path("history/"+e.At.Format("2006-01")+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return ErrHistory
	}
	_, err = f.Write(append(line, '\n'))
	if errors.Join(err, f.Sync(), f.Close()) != nil {
		return ErrHistory
	}
	return nil
}

// Events returns what happened since a time, oldest first, and the number of
// lines that could not be read.
func (s Store) Events(since time.Time) (events []Event, damaged int, err error) {
	files, err := filepath.Glob(s.path("history/*.jsonl")) // sorted by month
	if err != nil {
		return nil, 0, err
	}
	for _, name := range files {
		if strings.TrimSuffix(filepath.Base(name), ".jsonl") < since.UTC().Format("2006-01") {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			return nil, 0, err
		}
		lines := bufio.NewScanner(bytes.NewReader(data))
		lines.Buffer(nil, 1<<20)
		for lines.Scan() {
			var e Event
			if json.Unmarshal(lines.Bytes(), &e) != nil {
				damaged++
			} else if !e.At.Before(since) {
				events = append(events, e)
			}
		}
		if lines.Err() != nil {
			damaged++
		}
	}
	return events, damaged, nil
}

func (s Store) prune() error {
	files, err := filepath.Glob(s.path("history/*.jsonl"))
	oldest := time.Now().UTC().AddDate(0, -months, 0).Format("2006-01")
	for _, name := range files {
		if strings.TrimSuffix(filepath.Base(name), ".jsonl") < oldest {
			err = errors.Join(err, os.Remove(name))
		}
	}
	return err
}
