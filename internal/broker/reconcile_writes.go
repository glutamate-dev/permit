package broker

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/trail"
)

// A dispatch without a recorded reply may have reached AWS at any moment
// before the host CLI gave up.
const replyLimit = time.Minute

// SentWrites lists the ECS updates that Permit sent to one account since a
// moment, including restores. It counts session files that are damaged or
// whose target can no longer be established, and keeps what it could read.
func SentWrites(home, account string, since time.Time) ([]trail.Write, int, error) {
	dir, err := audit.Dir(home, false)
	if err != nil || dir == "" {
		return nil, 0, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, 0, audit.ErrHistory
	}
	var writes []trail.Write
	unreadable := 0
	for _, entry := range entries {
		if !policy.JournalName.MatchString(entry.Name()) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		found, err := sessionWrites(path)
		damaged := err != nil
		for _, w := range found {
			if w.From.Before(since) {
				continue
			}
			// Permit saves the approved plan before it sends anything. The
			// session's own scope can change after a proposal.
			target, err := savedTarget(path, w.Change)
			if err != nil {
				damaged = true
			} else if target.Account == account {
				w.Region, w.Cluster = target.Region, target.Cluster
				writes = append(writes, w)
			}
		}
		if damaged {
			unreadable++
		}
	}
	return writes, unreadable, nil
}

func savedTarget(session, change string) (aws.Scope, error) {
	f, err := audit.OpenJournal(session + "." + change + ".json")
	if err != nil {
		return aws.Scope{}, err
	}
	defer f.Close()
	p, err := recoveryPlan(f)
	return p.ECS, err
}

// Refused writes changed nothing and are left out.
func sessionWrites(path string) ([]trail.Write, error) {
	f, err := audit.OpenJournal(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	type step struct {
		change string
		number int
	}
	var writes []trail.Write
	sent := map[step]trail.Write{}
	err = audit.Walk(f, func(e audit.Event) error {
		c := e.Change
		if c == nil || c.Step == 0 {
			return nil
		}
		key := step{c.ID, c.Step}
		if c.State == "applying" || c.State == "rolling_back" {
			sent[key] = trail.Write{Change: c.ID, Request: e.Request, Name: strings.TrimPrefix(c.Target, "ecs "),
				From: e.At, Until: e.At.Add(replyLimit)}
			return nil
		}
		w, ok := sent[key]
		if !ok {
			return nil
		}
		delete(sent, key)
		w.Until = e.At
		switch c.State {
		case "verifying", "checking_restore":
			w.Accepted = true
			writes = append(writes, w)
		case "unconfirmed", "rollback_unconfirmed":
			writes = append(writes, w)
		}
		return nil
	})
	for _, w := range sent {
		writes = append(writes, w)
	}
	return writes, err
}
