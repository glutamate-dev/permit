package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/policy"
)

const StatusUsage = "permit status [--since 24h] [--events | --request ID] [--json]"

type ActionCount struct {
	Action string     `json:"action"`
	Result string     `json:"result"`
	Count  int        `json:"count"`
	At     *time.Time `json:"at,omitempty"`
}

type SessionSummary struct {
	Changes   []changes.Receipt `json:"changes,omitempty"`
	current   *Effective
	progress  map[string]changes.Progress
	proposals map[string]*proposalTrace
	SessionInfo
	Events     []Event       `json:"events,omitempty"`
	Incomplete []string      `json:"incompleteRequests,omitempty"`
	Start      time.Time     `json:"start"`
	Last       time.Time     `json:"last"`
	State      string        `json:"state"`
	Reads      int           `json:"reads"`
	Writes     int           `json:"writes,omitempty"`
	Restores   int           `json:"restores,omitempty"`
	Blocked    int           `json:"blocked"`
	Invalid    int           `json:"invalid"`
	Failed     int           `json:"failed"`
	Partial    int           `json:"partial"`
	Services   int           `json:"serviceRows"`
	Actions    []ActionCount `json:"actions"`
}

type Report struct {
	Since      time.Time        `json:"since"`
	Sessions   []SessionSummary `json:"sessions"`
	Unreadable int              `json:"unreadable"`
}

func (s *SessionSummary) add(key, result string, timeline bool) {
	if timeline {
		at := s.Last
		s.Actions = append(s.Actions, ActionCount{Action: key, Result: result, Count: 1, At: &at})
		return
	}
	for i, a := range s.Actions {
		if a.Action == key && a.Result == result {
			s.Actions[i].Count++
			return
		}
	}
	s.Actions = append(s.Actions, ActionCount{Action: key, Result: result, Count: 1})
}

func (i SessionInfo) valid() bool {
	if !aws.NamePattern.MatchString(i.Project) {
		return false
	}
	aws := len(i.Account) == 4 && aws.AccountID.MatchString("00000000"+i.Account) && len(i.Region) <= 64 && aws.RegionName.MatchString(i.Region)
	local := i.Account == "" && i.Region == ""
	switch i.Provider {
	case "kubectl", "git":
		return local && slices.Contains(policy.Launchers, i.Agent)
	case "session", "changes", "mysql", "redshift":
		return (local || aws) && slices.Contains(policy.Launchers, i.Agent)
	case "":
		return aws && (slices.Contains(policy.Launchers, i.Agent) || i.Agent == "console" || i.Agent == "inspect")
	}
	return false
}

func ReadActivity(home string, since time.Time, timeline bool) (Report, error) {
	return readActivity(home, since, timeline, "", "")
}

func MatchingActivity(home string, since time.Time, timeline bool, change string) (Report, error) {
	return readActivity(home, since, timeline, "", change)
}

func RequestActivity(home string, since time.Time, id string) (Report, error) {
	if !policy.RequestID.MatchString(id) {
		return Report{}, policy.UsageError("Expected a request ID from permit status --events")
	}
	return readActivity(home, since, true, id, "")
}

func readActivity(home string, since time.Time, timeline bool, request, change string) (Report, error) {
	r := Report{Since: since.UTC(), Sessions: []SessionSummary{}}
	dir, err := Dir(home, false)
	if err != nil || dir == "" {
		return r, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return r, ErrHistory
	}
	for _, e := range entries {
		if !policy.JournalName.MatchString(e.Name()) {
			continue
		}
		st, err := e.Info()
		if err != nil || !st.Mode().IsRegular() {
			r.Unreadable++
			continue
		}
		if st.ModTime().Before(since) {
			continue
		}
		f, err := OpenJournal(filepath.Join(dir, e.Name()))
		if err != nil {
			r.Unreadable++
			continue
		}
		s, matched, err := summarize(f, timeline, request, change)
		f.Close()
		if err != nil {
			r.Unreadable++
			continue
		}
		if matched && !s.Last.Before(since) {
			r.Sessions = append(r.Sessions, s)
		}
	}
	slices.SortFunc(r.Sessions, func(a, b SessionSummary) int { return b.Last.Compare(a.Last) })
	return r, nil
}

func Quantity(n int, noun string) string {
	if n != 1 {
		noun += "s"
	}
	return fmt.Sprintf("%d %s", n, noun)
}

func scopeText(scope policy.Scope) string {
	var out strings.Builder
	for _, field := range []struct{ label, value string }{
		{"preset", scope.Preset}, {"cluster", scope.Cluster}, {"grant", scope.Grant},
		{"namespace", scope.Namespace}, {"database", scope.Database}, {"remote", scope.Remote},
	} {
		if field.value != "" {
			fmt.Fprintf(&out, " · %s %s", field.label, field.value)
		}
	}
	return out.String()
}

// Name what a session could reach when it started.
func (e *Effective) providers() string {
	var names []string
	for _, p := range []struct{ prefix, label string }{
		{"aws.", "AWS"}, {"kube.", "Kubernetes"}, {"mysql.", "MySQL"}, {"redshift.", "Redshift"}, {"git.", "Git"}, {"changes.propose", "Proposals"},
	} {
		if slices.ContainsFunc(e.Rules, func(r policy.Ref) bool { return strings.HasPrefix(r.ID, p.prefix) }) {
			names = append(names, p.label)
		}
	}
	if len(names) == 0 {
		return "No access"
	}
	return strings.Join(names, " + ")
}

func (r Report) Text() string {
	var out strings.Builder
	if r.Since.IsZero() {
		fmt.Fprintf(&out, "Permit · %s · all retained activity\n", Quantity(len(r.Sessions), "session"))
	} else {
		fmt.Fprintf(&out, "Permit · %s · activity since %s\n", Quantity(len(r.Sessions), "session"), r.Since.Format("02 Jan 15:04 UTC"))
	}
	if r.Unreadable > 0 {
		fmt.Fprintf(&out, "Warning · %s\n", Quantity(r.Unreadable, "unreadable session file"))
	}
	if len(r.Sessions) == 0 {
		out.WriteString("No recorded activity in this window.\n")
		return out.String()
	}
	labels := map[string]string{"sh": "Zsh", "codex": "Codex", "claude": "Claude Code", "inspect": "Inspect", "console": "Console"}
	for _, s := range r.Sessions {
		mode := "…" + s.Account + " " + s.Region
		if s.Provider == "mysql" || s.Provider == "redshift" {
			mode = s.Provider + " · " + mode
		} else if s.Provider == "kubectl" {
			mode = "Kubernetes"
		} else if s.Provider == "git" {
			mode = "Git"
		} else if s.Provider == "session" {
			mode = s.Effective.providers()
		} else if s.Provider == "changes" {
			mode = "Change sets"
			if s.Account != "" {
				mode += " · …" + s.Account + " " + s.Region
			}
		}
		fmt.Fprintf(&out, "\n%s  %s · %s · %s · %s\n", s.Last.Format("02 Jan 15:04"), labels[s.Agent], s.Project, mode, s.State)
		fmt.Fprintf(&out, "  %s · %d blocked", Quantity(s.Reads, "read"), s.Blocked)
		if s.Provider == "changes" || s.Provider == "git" || s.Writes > 0 {
			fmt.Fprintf(&out, " · %s accepted", Quantity(s.Writes, "write"))
			if s.Restores > 0 {
				fmt.Fprintf(&out, " including %s", Quantity(s.Restores, "restore"))
			}
		}
		if s.Invalid > 0 {
			fmt.Fprintf(&out, " · %d invalid", s.Invalid)
		}
		if s.Failed > 0 {
			fmt.Fprintf(&out, " · %d failed", s.Failed)
		}
		if s.Partial > 0 {
			fmt.Fprintf(&out, " · %d partial", s.Partial)
		}
		if s.Services > 0 {
			fmt.Fprintf(&out, " · %s returned", Quantity(s.Services, "service row"))
		}
		out.WriteByte('\n')
		if len(s.Events) > 0 {
			if s.Effective != nil {
				fmt.Fprint(&out, "  Effective policy ", s.Effective.Digest)
				scope := s.Effective.Scope
				out.WriteString(scopeText(scope))
				out.WriteByte('\n')
				for _, name := range sortedKeys(s.Effective.Scopes) {
					fmt.Fprintf(&out, "    %s%s\n", name, scopeText(s.Effective.Scopes[name]))
				}
			}
			for _, e := range s.Events {
				fmt.Fprintln(&out, e.text())
			}
			for _, change := range s.Changes {
				fmt.Fprintf(&out, "  %s · %s · %s\n", change.Request, change.ID, change.State)
				fmt.Fprintf(&out, "    Plan SHA-256  %s\n", change.Digest)
				for _, step := range change.Results {
					fmt.Fprintf(&out, "    %s · %s\n", step.Target, strings.TrimSpace(step.State+" "+step.Rollback))
				}
			}
			for _, id := range s.Incomplete {
				state := "unconfirmed"
				if s.State == "active" {
					state = "pending"
				}
				fmt.Fprintf(&out, "  %s  outcome %s\n", id, state)
			}
			continue
		}
		for _, a := range s.Actions {
			result := a.Result
			switch a.Result {
			case "policy", "scope":
				result = "blocked (" + a.Result + ")"
			case "usage":
				result = "invalid input"
			}
			if a.At != nil {
				fmt.Fprintf(&out, "  %s  %-16s %s\n", a.At.UTC().Format("15:04:05"), result, a.Action)
			} else {
				fmt.Fprintf(&out, "  %2d × %-16s %s\n", a.Count, result, a.Action)
			}
		}
	}
	out.WriteString("\nBroker requests only · totals cover the listed activity\n")
	return out.String()
}
