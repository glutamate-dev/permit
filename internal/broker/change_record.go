package broker

import (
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

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/changes"
)

var errRecovery = errors.New("No verifiable recovery record for this set. Check permit changes status ID and live state")

// Keep the exact approved snapshot next to the journal. Ordinary history
// output continues to expose only typed actions, digests and outcomes.
func retainRecovery(home string, p changes.Plan) error {
	dir, err := audit.Dir(home, false)
	if err != nil || dir == "" || !p.Valid() {
		return audit.ErrHistory
	}
	path := filepath.Join(dir, p.Session+"."+p.ID+".json")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return audit.ErrHistory
	}
	defer f.Close()
	if json.NewEncoder(f).Encode(p) != nil || f.Sync() != nil {
		return audit.ErrHistory
	}
	return nil
}

// Lock the record for the entire manual review and execution. A second
// terminal may neither approve the same restore nor prune its evidence.
func lockRecovery(home, id string) (changes.Plan, *os.File, error) {
	var zero changes.Plan
	dir, err := audit.Dir(home, false)
	if err != nil || dir == "" || !changes.IDPattern.MatchString(id) {
		return zero, nil, errRecovery
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return zero, nil, errRecovery
	}
	var name string
	for _, entry := range entries {
		if audit.RecoveryName.MatchString(entry.Name()) && strings.HasSuffix(entry.Name(), "."+id+".json") {
			if name != "" {
				return zero, nil, errRecovery
			}
			name = entry.Name()
		}
	}
	if name == "" {
		return zero, nil, errRecovery
	}
	f, err := audit.OpenJournal(filepath.Join(dir, name))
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

func recoveryPlan(f *os.File) (changes.Plan, error) {
	st, err := f.Stat()
	if err != nil || !time.Now().Before(st.ModTime().Add(audit.Lifetime)) {
		return changes.Plan{}, errRecovery
	}
	data, err := io.ReadAll(io.LimitReader(f, 65538))
	var p changes.Plan
	if err != nil || len(data) > 65537 || bounded.DecodeJSON(data, &p) != nil || !p.Valid() ||
		p.Session+"."+p.ID+".json" != filepath.Base(f.Name()) {
		return changes.Plan{}, errRecovery
	}
	return p, nil
}

// Discovery stays offline. A matching live target is still required during
// the actual review. Don't print any versions from the private records.
func listRecoveries(w io.Writer, home string) error {
	dir, err := audit.Dir(home, false)
	if err != nil {
		return err
	}
	var entries []os.DirEntry
	if dir != "" {
		entries, err = os.ReadDir(dir)
		if err != nil {
			return audit.ErrHistory
		}
	}
	var rows []string
	for _, entry := range entries {
		if !audit.RecoveryName.MatchString(entry.Name()) {
			continue
		}
		f, err := audit.OpenJournal(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		p, err := recoveryPlan(f)
		f.Close()
		if err != nil {
			continue
		}
		e, err := recordedChange(filepath.Join(dir, p.Session), p)
		if err != nil || !changes.RecoverableState(e.Receipt.State) {
			continue
		}
		var targets []string
		for i, x := range p.Steps {
			if _, ok := x.Inverse(); ok && e.Candidate(i, true) {
				targets = append(targets, x.Spec.Target())
			}
		}
		if len(targets) > 0 {
			rows = append(rows, fmt.Sprintf("%s  %s  %-12s  %s  %s", p.Created.UTC().Format(time.RFC3339), p.ID, e.Receipt.State, strconv.QuoteToASCII(filepath.Base(p.Workspace)), strings.Join(targets, ", ")))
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
func recordedChange(path string, p changes.Plan) (*queuedChange, error) {
	if filepath.Base(path) != p.Session {
		return nil, errRecovery
	}
	f, err := audit.OpenJournal(path)
	if err != nil {
		return nil, errRecovery
	}
	defer f.Close()
	progress, err := audit.Replay(f, p)
	if err != nil {
		return nil, errRecovery
	}
	return &queuedChange{plan: p, Progress: progress}, nil
}
