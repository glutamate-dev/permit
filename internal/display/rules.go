// Package display formats policy views for the terminal and the CLI.
package display

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/policy"
)

func Scope(w io.Writer, s policy.Scope) {
	fmt.Fprint(w, "Scope · ", s.Source)
	if s.Account != "" {
		fmt.Fprint(w, " · account …", s.Account)
	}
	if s.RolePinned {
		fmt.Fprint(w, " · role pinned")
	}
	if s.Region != "" {
		fmt.Fprint(w, " · ", s.Region)
	}
	if s.Cluster != "" {
		fmt.Fprint(w, " · ECS ", s.Cluster)
	}
	if s.Preset != "" {
		fmt.Fprint(w, " · ", s.Preset)
	}
	if s.Grant != "" {
		fmt.Fprint(w, " · grant ", s.Grant)
	}
	if s.Namespace != "" {
		fmt.Fprint(w, " · namespace ", s.Namespace)
	}
	if s.Database != "" {
		fmt.Fprint(w, " · database ", s.Database)
	}
	if s.Remote != "" {
		fmt.Fprint(w, " · remote ", s.Remote)
	}
	fmt.Fprintln(w)
}

func printRule(w io.Writer, prefix string, r policy.Rule) {
	fmt.Fprintf(w, "%s%s v%d · %s · %s · %s · %s\n", prefix, r.ID, r.Revision, r.Source, r.Effect, r.Action, r.Capability)
	for _, opt := range r.Options {
		requirement := "required"
		if opt.Optional {
			requirement = "optional"
		}
		if opt.Resource {
			requirement += ", name recorded"
		}
		fmt.Fprintf(w, "    --%s (%s) %s\n", opt.Name, requirement, opt.Limit)
	}
	for _, line := range []struct {
		name   string
		values []string
	}{{"Requires", r.Requires}, {"Limits", r.Limits}, {"Fields", r.Fields}, {"Recorded names", r.Names}} {
		if len(line.values) > 0 {
			fmt.Fprintf(w, "    %s · %s\n", line.name, strings.Join(line.values, ", "))
		}
	}
	fmt.Fprintf(w, "    Example · %s\n    Blocked · %s\n", r.Example, r.Blocked)
}

func Rules(s policy.Snapshot) string {
	var out strings.Builder
	Scope(&out, s.Scope)
	for _, name := range slices.Sorted(maps.Keys(s.Scopes)) {
		fmt.Fprint(&out, name, " · ")
		Scope(&out, s.Scopes[name])
	}
	fmt.Fprintf(&out, "%d rules · deny by default · %s\n", len(s.Rules), s.Digest())
	for _, id := range s.Excluded {
		fmt.Fprintln(&out, "Disabled ·", id)
	}
	for _, r := range s.Rules {
		printRule(&out, "", r)
	}
	return out.String()
}

func Diff(accepted, current policy.Snapshot) string {
	var out strings.Builder
	fmt.Fprintln(&out, "Rules changed · protected execution paused until explicitly saved again")
	fmt.Fprintf(&out, "Accepted · %s\nInstalled · %s\n", accepted.Digest(), current.Digest())
	writeDifferences(&out, accepted, current)
	return out.String()
}

func ProjectDiff(accepted, current policy.Snapshot) string {
	var out strings.Builder
	fmt.Fprintln(&out, "Proposed .permit.json changes · host approval unchanged")
	fmt.Fprintf(&out, "Accepted · %s\nProposed · %s\n", accepted.Digest(), current.Digest())
	writeDifferences(&out, accepted, current)
	return out.String()
}

func writeDifferences(out io.Writer, accepted, current policy.Snapshot) {
	if accepted.Scope != current.Scope {
		fmt.Fprint(out, "- ")
		Scope(out, accepted.Scope)
		fmt.Fprint(out, "+ ")
		Scope(out, current.Scope)
	}
	for _, id := range accepted.Excluded {
		if !slices.Contains(current.Excluded, id) {
			fmt.Fprintln(out, "- Disabled ·", id)
		}
	}
	for _, id := range current.Excluded {
		if !slices.Contains(accepted.Excluded, id) {
			fmt.Fprintln(out, "+ Disabled ·", id)
		}
	}
	for _, change := range policy.Diff(accepted, current) {
		if change.Before != nil {
			printRule(out, "- ", *change.Before)
		}
		if change.After != nil {
			printRule(out, "+ ", *change.After)
		}
	}
}
