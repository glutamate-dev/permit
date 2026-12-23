package audit

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/glutamate-dev/permit/internal/policy"
)

// Retire only closed session files. A separate lock per writer keeps a
// long-running idle session safe while other agents start and finish.
func PruneHistory(dir string, cutoff time.Time, budget int64) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ErrHistory
	}
	var files []os.FileInfo
	attachments := map[string][]os.FileInfo{}
	for _, entry := range entries {
		match := RecoveryName.FindStringSubmatch(entry.Name())
		if !entry.Type().IsRegular() || match == nil && !policy.JournalName.MatchString(entry.Name()) {
			continue
		}
		st, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return ErrHistory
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
						return ErrHistory
					}
				}
			}
			continue
		}
		path := filepath.Join(dir, st.Name())
		f, err := OpenJournal(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return ErrHistory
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
			return ErrHistory
		}
	}
	for name, records := range attachments {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			continue
		}
		for _, record := range records {
			if err := retireRecovery(dir, record); err != nil && !errors.Is(err, syscall.EWOULDBLOCK) {
				return ErrHistory
			}
		}
	}
	return nil
}

func retireRecovery(dir string, st os.FileInfo) error {
	path := filepath.Join(dir, st.Name())
	f, err := OpenJournal(path)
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
		return ErrHistory
	}
	if err = os.Remove(path); os.IsNotExist(err) {
		return nil
	}
	return err
}
