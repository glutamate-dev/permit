package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

const statusUsage = "permit status [--since 24h] [--events] [--json]"

type actionCount struct {
	Action string     `json:"action"`
	Result string     `json:"result"`
	Count  int        `json:"count"`
	At     *time.Time `json:"at,omitempty"`
}

type sessionSummary struct {
	sessionInfo
	Start    time.Time     `json:"start"`
	Last     time.Time     `json:"last"`
	State    string        `json:"state"`
	Reads    int           `json:"reads"`
	Writes   int           `json:"writes,omitempty"`
	Restores int           `json:"restores,omitempty"`
	Blocked  int           `json:"blocked"`
	Invalid  int           `json:"invalid"`
	Failed   int           `json:"failed"`
	Partial  int           `json:"partial"`
	Services int           `json:"serviceRows"`
	Actions  []actionCount `json:"actions"`
}

type activityReport struct {
	Since      time.Time        `json:"since"`
	Sessions   []sessionSummary `json:"sessions"`
	Unreadable int              `json:"unreadable"`
}

func (s *sessionSummary) add(key, result string, timeline bool) {
	if timeline {
		at := s.Last
		s.Actions = append(s.Actions, actionCount{Action: key, Result: result, Count: 1, At: &at})
		return
	}
	for i, a := range s.Actions {
		if a.Action == key && a.Result == result {
			s.Actions[i].Count++
			return
		}
	}
	s.Actions = append(s.Actions, actionCount{Action: key, Result: result, Count: 1})
}

func (i sessionInfo) valid() bool {
	if !namePattern.MatchString(i.Project) {
		return false
	}
	aws := len(i.Account) == 4 && accountID.MatchString("00000000"+i.Account) && len(i.Region) <= 64 && regionName.MatchString(i.Region)
	local := i.Account == "" && i.Region == ""
	switch i.Provider {
	case "kubectl", "git":
		return local && slices.Contains(launchers, i.Agent)
	case "changes":
		return (local || aws) && slices.Contains(launchers, i.Agent)
	case "":
		return aws && (slices.Contains(launchers, i.Agent) || i.Agent == "console" || i.Agent == "inspect")
	}
	return false
}

// Parse a bounded line at a time. Never render unvalidated strings from disk.
// A crash can leave a final partial line or a decision without an outcome.
func summarize(f *os.File, timeline bool) (sessionSummary, error) {
	s := sessionSummary{State: "interrupted", Actions: []actionCount{}}
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
	active := errors.Is(err, syscall.EWOULDBLOCK)
	if err != nil && !active {
		return s, err
	}
	if active {
		s.State = "active"
	}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 2048), 4096)
	pending := ""
	inFlight := map[string]string{}
	ended := false
	for scanner.Scan() {
		var e event
		if json.Unmarshal(scanner.Bytes(), &e) != nil || e.At.IsZero() || ended && (e.Kind != "change" || e.Change == nil || e.Change.Manual == "") {
			if s.Start.IsZero() {
				return s, errHistory
			}
			s.State = "incomplete"
			break
		}
		s.Last = e.At
		if s.Start.IsZero() {
			if e.Kind != "start" || e.Session == nil || !e.Session.valid() {
				return s, errHistory
			}
			s.Start = e.At
			s.sessionInfo = *e.Session
			continue
		}
		// Approval events can be interleaved with an unrelated broker read.
		if e.Kind == "change" {
			if s.Provider != "changes" || e.Change == nil || !e.Change.valid() {
				return s, errHistory
			}
			a := *e.Change
			label := a.label()
			switch a.State {
			case "pending", "waiting":
				inFlight[label] = "cancelled"
			case "approved":
				inFlight[label] = "interrupted"
			case "applying":
				inFlight[label] = "unconfirmed"
			case "verifying":
				s.Writes++
				inFlight[label] = "verify_unknown"
			case "checking_restore":
				s.Writes++
				s.Restores++
				inFlight[label] = "restore_unknown"
			case "rolling_back":
				inFlight[label] = "interrupted"
				if a.Step > 0 {
					inFlight[label] = "rollback_unconfirmed"
				}
			case "applied", "rolled_back", "count_restored":
				// Earlier versions logged accepted writes without a separate
				// readback phase. Keep their counts without double-counting.
				if a.Step > 0 && inFlight[label] != "verify_unknown" && inFlight[label] != "restore_unknown" {
					s.Writes++
					if a.State != "applied" {
						s.Restores++
					}
				}
				delete(inFlight, label)
			default:
				delete(inFlight, label)
			}
			state := a.State
			if a.Manual != "" && a.Step == 0 && state == "rolling_back" {
				state = "manual rollback"
			}
			s.add(label, state, timeline)
			continue
		}
		if pending != "" {
			push := strings.HasPrefix(pending, "git push ")
			if e.Kind != "ok" && e.Kind != "failed" && (e.Kind != "unconfirmed" || !push) || e.Git != nil && (!push || !e.Git.valid()) {
				return s, errHistory
			}
			if e.Kind == "ok" {
				if e.Git != nil && e.Git.Commit != "" {
					s.Writes++
					pending += fmt.Sprintf(" · %s · %s", e.Git.Commit[:12], quantity(e.Git.Commits, "new commit"))
				} else if !strings.HasPrefix(pending, "changes ") {
					s.Reads++
				}
				if e.Partial {
					s.Partial++
				}
				s.Services += e.Services
			} else if e.Kind == "failed" {
				s.Failed++
			}
			s.add(pending, e.Kind, timeline)
			pending = ""
			continue
		}
		switch e.Kind {
		case "end", "error":
			ended = true
			s.State = "closed"
			if e.Kind == "error" {
				s.State = "error"
			}
		case "allow", "policy", "scope", "usage":
			if !knownAction(e.Action) && e.Action != "unknown" {
				return s, errHistory
			}
			if e.Kind == "allow" {
				pending = e.Action
				if e.Git != nil {
					if e.Action != "git push" || !e.Git.valid() {
						return s, errHistory
					}
					pending += " " + e.Git.Branch
				}
				continue
			}
			if e.Kind == "usage" {
				s.Invalid++
			} else {
				s.Blocked++
			}
			s.add(e.Action, e.Kind, timeline)
		default:
			return s, errHistory
		}
	}
	if s.Start.IsZero() || scanner.Err() != nil {
		return s, errHistory
	}
	if !active {
		for label, result := range inFlight {
			s.add(label, result, timeline)
		}
	}
	if pending != "" {
		result := "unconfirmed"
		if active {
			result = "pending"
		}
		s.add(pending, result, timeline)
	}
	return s, nil
}

func readActivity(home string, since time.Time, timeline bool) (activityReport, error) {
	return matchingActivity(home, since, timeline, "")
}

func matchingActivity(home string, since time.Time, timeline bool, change string) (activityReport, error) {
	r := activityReport{Since: since.UTC(), Sessions: []sessionSummary{}}
	dir, err := historyDir(home, false)
	if err != nil || dir == "" {
		return r, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return r, errHistory
	}
	for _, e := range entries {
		if !journalName.MatchString(e.Name()) {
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
		f, err := openJournal(filepath.Join(dir, e.Name()))
		if err != nil {
			r.Unreadable++
			continue
		}
		if change != "" && !containsChange(f, change) {
			f.Close()
			continue
		}
		s, err := summarize(f, timeline)
		f.Close()
		if err != nil {
			r.Unreadable++
			continue
		}
		if !s.LegacyDemo && !s.Last.Before(since) {
			r.Sessions = append(r.Sessions, s)
		}
	}
	slices.SortFunc(r.Sessions, func(a, b sessionSummary) int { return b.Last.Compare(a.Last) })
	return r, nil
}

func quantity(n int, noun string) string {
	if n != 1 {
		noun += "s"
	}
	return fmt.Sprintf("%d %s", n, noun)
}

func (r activityReport) text() string {
	var out strings.Builder
	fmt.Fprintf(&out, "Permit · %s · activity since %s\n", quantity(len(r.Sessions), "session"), r.Since.Format("02 Jan 15:04 UTC"))
	if r.Unreadable > 0 {
		fmt.Fprintf(&out, "Warning · %s\n", quantity(r.Unreadable, "unreadable session file"))
	}
	if len(r.Sessions) == 0 {
		out.WriteString("No recorded activity in this window.\n")
		return out.String()
	}
	labels := map[string]string{"sh": "Zsh", "codex": "Codex", "claude": "Claude Code", "inspect": "Inspect", "console": "Console"}
	for _, s := range r.Sessions {
		mode := "…" + s.Account + " " + s.Region
		if s.Provider == "kubectl" {
			mode = "Kubernetes"
		} else if s.Provider == "git" {
			mode = "Git"
		} else if s.Provider == "changes" {
			mode = "Change sets"
			if s.Account != "" {
				mode += " · …" + s.Account + " " + s.Region
			}
		}
		fmt.Fprintf(&out, "\n%s  %s · %s · %s · %s\n", s.Last.Format("02 Jan 15:04"), labels[s.Agent], s.Project, mode, s.State)
		fmt.Fprintf(&out, "  %s · %d blocked", quantity(s.Reads, "read"), s.Blocked)
		if s.Provider == "changes" || s.Provider == "git" {
			fmt.Fprintf(&out, " · %s accepted", quantity(s.Writes, "write"))
			if s.Restores > 0 {
				fmt.Fprintf(&out, " including %s", quantity(s.Restores, "restore"))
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
			fmt.Fprintf(&out, " · %s returned", quantity(s.Services, "service row"))
		}
		out.WriteByte('\n')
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
	out.WriteString("\nBroker requests only · totals cover each listed session\n")
	return out.String()
}

func status(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	since := fs.Duration("since", 24*time.Hour, "recent activity")
	timeline := fs.Bool("events", false, "show individual outcomes in time order")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(w, statusUsage)
		return nil
	} else if err != nil || fs.NArg() != 0 || *since <= 0 {
		return errors.New(statusUsage)
	}
	home, _, err := localPaths()
	if err != nil {
		return err
	}
	report, err := readActivity(home, time.Now().Add(-*since), *timeline)
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(w).Encode(report)
	}
	_, err = io.WriteString(w, report.text())
	return err
}
