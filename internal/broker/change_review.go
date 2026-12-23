package broker

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/settings"
)

var errReview = errors.New("No active pending change set for that ID. Use permit changes list or permit status --events")

// A review is live only while its broker holds the journal lock. Elapsed
// time alone never authorizes or retires a proposal.
func reviewActive(home string, p changes.Plan) (bool, error) {
	dir, err := audit.Dir(home, false)
	if err != nil || dir == "" {
		return false, err
	}
	f, err := audit.OpenJournal(filepath.Join(dir, p.Session))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return true, nil
	}
	return false, err
}

func pruneReviews(home string) {
	for _, kind := range []string{"change", "decision"} {
		ids, err := settings.GrantNames(home, kind)
		if err != nil {
			continue
		}
		for _, id := range ids {
			if !changes.IDPattern.MatchString(id) {
				continue
			}
			path, err := settings.GrantFile(home, kind, id)
			if err != nil {
				continue
			}
			if kind == "change" {
				p, err := settings.ReadPlan(home, id)
				if err != nil {
					continue
				}
				if active, err := reviewActive(home, p); err != nil || active {
					continue
				}
			} else {
				plan, err := settings.GrantFile(home, "change", id)
				if err != nil {
					continue
				}
				if _, err := os.Lstat(plan); !os.IsNotExist(err) {
					continue
				}
				if _, err := settings.ReadDecision(home, id); err != nil {
					continue
				}
			}
			_ = os.Remove(path)
		}
	}
}

// A private journal lock distinguishes a running broker from files left
// behind by an interrupted session. Only that broker holds an executable plan.
func pendingReview(home, id string) (changes.Plan, error) {
	p, err := settings.ReadPlan(home, id)
	if err != nil {
		return changes.Plan{}, errReview
	}
	if active, err := reviewActive(home, p); err != nil || !active {
		return changes.Plan{}, errReview
	}
	path, err := settings.GrantFile(home, "decision", id)
	if err != nil {
		return changes.Plan{}, errReview
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return changes.Plan{}, errReview
	}
	return p, nil
}

func listChanges(w io.Writer, home string) error {
	ids, err := settings.GrantNames(home, "change")
	if err != nil {
		return err
	}
	found := false
	for _, id := range ids {
		p, err := pendingReview(home, id)
		if err != nil {
			continue
		}
		found = true
		if _, err = fmt.Fprintf(w, "%s  %s  %s  %d targets  proposed %s\n", p.ID, p.Agent, strconv.QuoteToASCII(filepath.Base(p.Workspace)), len(p.Steps), p.Created.Format(time.RFC3339)); err != nil {
			return err
		}
	}
	if !found {
		_, err = fmt.Fprintln(w, "No pending change sets.")
	}
	return err
}

// Invoked only by the host CLI on an interactive terminal. Neither the
// agent's command stream nor its writable request directory is consulted.
func reviewChange(home, id string, in io.Reader, w io.Writer) error {
	p, err := pendingReview(home, id)
	if err != nil {
		return err
	}
	challenge := "approve " + id[len(id)-6:]
	if _, err = fmt.Fprintf(w, "%s\nType %q to apply, reject [feedback], revise FEEDBACK, or Enter to defer.\n> ", p.Render(), challenge); err != nil {
		return err
	}
	reader := changes.DecisionReader(in)
	line, err := reader.ReadString('\n')
	if err != nil {
		return errors.New("No decision recorded. Expected a complete line")
	}
	line = strings.TrimSuffix(line, "\n")
	if line == "" {
		return nil
	}
	d := changes.Decision{Schema: changes.PlanSchema, ID: id, Digest: changes.Digest(p)}
	if line == challenge {
		d.Choice = "approve"
		d.ConfirmedZero, err = p.ConfirmZero(reader, w, nil)
		if err != nil {
			return err
		}
	} else {
		d.Choice, d.Feedback, _ = strings.Cut(line, " ")
		if d.Choice == "approve" || !d.Valid() {
			return errors.New("No decision recorded. Check the approval code or use up to 240 printable ASCII characters of feedback")
		}
	}
	current, err := pendingReview(home, id)
	if err != nil || changes.Digest(current) != d.Digest {
		return errReview
	}
	// Exclusive publication means a second reviewer cannot replace a decision.
	if settings.PublishDecision(home, d) != nil {
		return errors.New("Could not publish decision. Check whether another reviewer already decided")
	}
	_, err = fmt.Fprintf(w, "Decision submitted. Check permit changes status %s for the outcome.\n", id)
	return err
}
