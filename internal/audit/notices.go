package audit

import (
	"io"
	"slices"

	"github.com/glutamate-dev/permit/internal/changes"
)

// Read only new events. The manual recovery process appends to the same
// journal, so its result supersedes any undelivered forward outcome.
func (j *Journal) TakeNotices(args []string) []changes.Notice {
	if j == nil || !j.notify {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	st, err := j.File.Stat()
	if err != nil || st.Size() <= j.noticeOffset {
		return nil
	}
	reader := io.NewSectionReader(j.File, j.noticeOffset, st.Size()-j.noticeOffset)
	notices := []changes.Notice{}
	err = walk(reader, func(ev Event, size int64) error {
		j.noticeOffset += size
		a := ev.Change
		if ev.Kind != "change" || a == nil || a.Step != 0 {
			return nil
		}
		if len(args) == 3 && args[0] == "changes" && args[1] == "status" && args[2] == a.ID {
			return nil
		}
		notices = slices.DeleteFunc(notices, func(n changes.Notice) bool { return n.ID == a.ID })
		if a.State != "pending" && a.State != "approved" {
			notices = append(notices, changes.Notice{ID: a.ID, State: a.State})
		}
		return nil
	})
	if err != nil {
		return nil
	}
	return notices
}
