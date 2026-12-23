package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var errRecovery = errors.New("No verifiable recovery record for this set. Check permit changes status ID and live state")

// Keep the exact approved snapshot next to the journal. Ordinary history
// output continues to expose only typed actions, digests and outcomes.
func retainRecovery(home string, p changePlan) error {
	dir, err := historyDir(home, false)
	if err != nil || dir == "" || !p.valid() {
		return errHistory
	}
	path := filepath.Join(dir, p.Session+"."+p.ID+".json")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errHistory
	}
	defer f.Close()
	if json.NewEncoder(f).Encode(p) != nil || f.Sync() != nil {
		return errHistory
	}
	return nil
}

func retireRecovery(dir string, st os.FileInfo) error {
	path := filepath.Join(dir, st.Name())
	f, err := openJournal(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	current, err := f.Stat()
	if err != nil || !os.SameFile(st, current) {
		return errHistory
	}
	if err = os.Remove(path); os.IsNotExist(err) {
		return nil
	}
	return err
}

// Lock the record for the entire manual review and execution. A second
// terminal may neither approve the same restore nor prune its evidence.
func lockRecovery(home, id string) (changePlan, *os.File, error) {
	var zero changePlan
	dir, err := historyDir(home, false)
	if err != nil || dir == "" || !changeID.MatchString(id) {
		return zero, nil, errRecovery
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return zero, nil, errRecovery
	}
	var name string
	for _, entry := range entries {
		if recoveryName.MatchString(entry.Name()) && strings.HasSuffix(entry.Name(), "."+id+".json") {
			if name != "" {
				return zero, nil, errRecovery
			}
			name = entry.Name()
		}
	}
	if name == "" {
		return zero, nil, errRecovery
	}
	f, err := openJournal(filepath.Join(dir, name))
	if err != nil {
		return zero, nil, errRecovery
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return zero, nil, errors.New("Another host is reviewing this recovery")
	}
	p, err := recoveryPlan(f)
	if err != nil || p.ID != id {
		f.Close()
		return zero, nil, errRecovery
	}
	return p, f, nil
}

func recoveryPlan(f *os.File) (changePlan, error) {
	st, err := f.Stat()
	if err != nil || !time.Now().Before(st.ModTime().Add(historyLifetime)) {
		return changePlan{}, errRecovery
	}
	data, err := io.ReadAll(io.LimitReader(f, 65538))
	var p changePlan
	if err != nil || len(data) > 65537 || json.Unmarshal(data, &p) != nil || !p.valid() ||
		p.Session+"."+p.ID+".json" != filepath.Base(f.Name()) {
		return changePlan{}, errRecovery
	}
	return p, nil
}

// Discovery stays offline. A matching live target is still required during
// the actual review. Don't print any versions from the private records.
func listRecoveries(w io.Writer, home string) error {
	dir, err := historyDir(home, false)
	if err != nil {
		return err
	}
	var entries []os.DirEntry
	if dir != "" {
		entries, err = os.ReadDir(dir)
		if err != nil {
			return errHistory
		}
	}
	var rows []string
	for _, entry := range entries {
		if !recoveryName.MatchString(entry.Name()) {
			continue
		}
		f, err := openJournal(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		p, err := recoveryPlan(f)
		f.Close()
		if err != nil {
			continue
		}
		e, err := recordedChange(filepath.Join(dir, p.Session), p)
		if err != nil || !recoverableState(e.receipt.State) {
			continue
		}
		var targets []string
		for i, x := range p.Steps {
			if _, ok := x.inverse(); ok && e.candidate(i, true) {
				targets = append(targets, x.Spec.target())
			}
		}
		if len(targets) > 0 {
			rows = append(rows, fmt.Sprintf("%s  %s  %-12s  %s  %s", p.Created.UTC().Format(time.RFC3339), p.ID, e.receipt.State, strconv.QuoteToASCII(filepath.Base(p.Workspace)), strings.Join(targets, ", ")))
		}
	}
	if len(rows) == 0 {
		_, err = fmt.Fprintln(w, "No retained change sets with outstanding reversible writes.")
		return err
	}
	slices.Sort(rows)
	slices.Reverse(rows)
	_, err = fmt.Fprintf(w, "%s\nUse permit changes rollback ID to check live state and review before confirming.\n", strings.Join(rows, "\n"))
	return err
}

// Rebuild per-step evidence from the trusted journal. A plan file alone
// never establishes approval, dispatch or acceptance.
func recordedChange(path string, p changePlan) (*queuedChange, error) {
	if filepath.Base(path) != p.Session {
		return nil, errRecovery
	}
	f, err := openJournal(path)
	if err != nil {
		return nil, errRecovery
	}
	defer f.Close()
	lockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
	active := errors.Is(lockErr, syscall.EWOULDBLOCK)
	if lockErr != nil && !active {
		return nil, errRecovery
	}
	e := &queuedChange{plan: p, digest: changeDigest(p), receipt: changeReceipt{ID: p.ID}}
	for _, step := range p.Steps {
		e.receipt.Results = append(e.receipt.Results, changeResult{Target: step.Spec.target(), State: "waiting"})
	}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 2048), 4096)
	approved := false
	for scanner.Scan() {
		var ev event
		if json.Unmarshal(scanner.Bytes(), &ev) != nil || ev.At.IsZero() {
			return nil, errRecovery
		}
		if ev.Kind != "change" || ev.Change == nil || ev.Change.ID != p.ID {
			continue
		}
		a := *ev.Change
		if !a.valid() || a.Digest != e.digest || a.Step > len(p.Steps) {
			return nil, errRecovery
		}
		if a.Manual != "" {
			e.manual = a.Manual
		}
		if a.Step == 0 {
			if a.State == "approved" {
				approved = true
			}
			e.receipt.State = a.State
			continue
		}
		i := a.Step - 1
		if a.Target != p.Steps[i].Spec.target() || a.Action != p.Steps[i].Spec.action() {
			return nil, errRecovery
		}
		if rollbackState(a.State) {
			e.receipt.Results[i].Rollback = a.State
			continue
		}
		e.receipt.Results[i].State = a.State
		if a.State == "applied" || a.State == "verifying" {
			e.accepted[i] = a.Accepted
		}
	}
	if scanner.Err() != nil || !approved {
		return nil, errRecovery
	}
	if !active && (e.receipt.State == "approved" || e.receipt.State == "rolling_back") {
		e.receipt.State = "interrupted"
		for i, r := range e.receipt.Results {
			switch r.State {
			case "applying":
				e.receipt.Results[i].State = "unconfirmed"
			case "verifying":
				e.receipt.Results[i].State = "verify_unknown"
			case "waiting":
				e.receipt.Results[i].State = "skipped"
			}
			if r.Rollback == "rolling_back" {
				e.receipt.Results[i].Rollback = "rollback_unconfirmed"
			} else if r.Rollback == "checking_restore" {
				e.receipt.Results[i].Rollback = "restore_unknown"
			}
		}
	}
	return e, nil
}
