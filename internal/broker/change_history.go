package broker

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/policy"
)

// Read the trusted session journal so the operator can still inspect an
// outcome after the broker exits and its transient review file disappears.
func changeStatus(w io.Writer, home, id string) error {
	if !changes.IDPattern.MatchString(id) {
		return policy.UsageError(ChangeUsage)
	}
	r, err := audit.MatchingActivity(home, time.Time{}, true, id)
	if err != nil {
		return err
	}
	for _, s := range r.Sessions {
		if s.Provider != "changes" && s.Provider != "session" {
			continue
		}
		for _, receipt := range s.Changes {
			if receipt.ID != id {
				continue
			}
			var out strings.Builder
			fmt.Fprintf(&out, "Change set %s · %s\nSession %s · %s · %s\nRequest %s\nPlan SHA-256  %s\n", id, receipt.State, s.Project, s.Agent, s.State, receipt.Request, receipt.Digest)
			for _, event := range s.Events {
				a := event.Change
				if a == nil || a.ID != id {
					continue
				}
				fmt.Fprintf(&out, "%s  %-12s", event.At.UTC().Format(time.RFC3339), a.StateLabel())
				if a.Step > 0 {
					fmt.Fprintf(&out, " #%d %s %s", a.Step, a.Target, a.Action)
				}
				fmt.Fprintln(&out, a.Detail())
			}
			for _, step := range receipt.Results {
				fmt.Fprintf(&out, "%s · %s\n", step.Target, strings.TrimSpace(step.State+" "+step.Rollback))
			}
			fmt.Fprintln(&out, changes.Guidance(receipt.State))
			_, err = io.WriteString(w, out.String())
			return err
		}
	}
	return errors.New("No recorded change set with that ID")
}
