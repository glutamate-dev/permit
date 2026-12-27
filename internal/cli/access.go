package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
)

const accessUsage = `permit access [--json]
permit access on ID... [--grant NAME] [--cluster NAME] [--yes]
permit access off ID...
permit access reset

Switch what agents may do in this checkout. Running sessions follow at their
next request. ID is a capability such as kube.logs, or one rule such as
aws.ecs.list-tasks or git.push. --yes skips the confirmation for sensitive
capabilities. Reset leaves only AWS reads on.`

// Access is host-only. Inside a session neither the command nor the files
// behind it are available.
func Access(args []string, in io.Reader, w io.Writer) error {
	if len(args) == 1 && slices.Contains([]string{"help", "--help", "-h"}, args[0]) {
		_, err := fmt.Fprintln(w, accessUsage)
		return err
	}
	if ipc.ClientDir() != "" {
		return policy.Denied("Only the operator can change access in a separate host terminal. Use permit rules")
	}
	home, cwd, err := session.LocalPaths()
	if err != nil {
		return err
	}
	return hostAccess(home, cwd, args, in, w, session.Interactive())
}

func hostAccess(home, cwd string, args []string, in io.Reader, w io.Writer, interactive bool) error {
	if len(args) == 0 {
		return printAccess(home, cwd, w, false)
	}
	verb, args := args[0], args[1:]
	var ids []string
	var choice settings.Choice
	yes := false
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; {
		case arg == "--yes":
			yes = true
		case (arg == "--grant" || arg == "--cluster") && i+1 < len(args):
			i++
			if arg == "--grant" {
				choice.Grant = args[i]
			} else {
				choice.Cluster = args[i]
			}
		case strings.HasPrefix(arg, "-"):
			return policy.UsageError(accessUsage)
		default:
			ids = append(ids, arg)
		}
	}
	plain := choice == (settings.Choice{}) && !yes
	switch {
	case verb == "--json" && len(args) == 0:
		return printAccess(home, cwd, w, true)
	case verb == "reset" && len(args) == 0:
		if err := settings.ResetAccess(home, cwd); err != nil {
			return err
		}
	case verb == "off" && len(ids) > 0 && plain:
		if err := settings.SwitchOff(home, cwd, ids); err != nil {
			return err
		}
	case verb == "on" && len(ids) > 0:
		if err := confirmAccess(ids, in, w, yes, interactive); err != nil {
			return err
		}
		if err := settings.SwitchOn(home, cwd, ids, choice); err != nil {
			return err
		}
	default:
		return policy.UsageError(accessUsage)
	}
	return printAccess(home, cwd, w, false)
}

func confirmAccess(ids []string, in io.Reader, w io.Writer, yes, interactive bool) error {
	sensitive := false
	for _, id := range ids {
		if c, ok := settings.LookupCapability(id); ok && c.Warning != "" {
			sensitive = true
			fmt.Fprintf(w, "%s · %s\n", c.ID, c.Warning)
		}
	}
	if !sensitive || yes {
		return nil
	}
	if !interactive {
		return errors.New("Nothing changed. Confirm in a terminal or add --yes")
	}
	fmt.Fprint(w, "Type y to switch on, or Enter to cancel.\n> ")
	line, err := bufio.NewReader(io.LimitReader(in, 64)).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "y" {
		return errors.New("Nothing changed")
	}
	return nil
}

func printAccess(home, cwd string, w io.Writer, asJSON bool) error {
	rows, err := settings.Switches(home, cwd)
	if err != nil {
		return err
	}
	if asJSON {
		type rule struct {
			ID     string `json:"id"`
			On     bool   `json:"on"`
			Locked bool   `json:"locked,omitempty"`
		}
		type row struct {
			ID      string `json:"id"`
			On      bool   `json:"on"`
			Detail  string `json:"detail,omitempty"`
			Problem string `json:"problem,omitempty"`
			Rules   []rule `json:"rules,omitempty"`
		}
		var out []row
		for _, s := range rows {
			r := row{ID: s.ID, On: s.On, Detail: s.Detail, Problem: s.Problem}
			for _, v := range s.Rules {
				r.Rules = append(r.Rules, rule{v.ID, v.On, v.Locked})
			}
			out = append(out, r)
		}
		return json.NewEncoder(w).Encode(out)
	}
	var out strings.Builder
	for _, s := range rows {
		state := "off"
		if s.On {
			state = "on"
		}
		fmt.Fprintf(&out, "%-3s  %-13s %s", state, s.ID, s.Label)
		if s.Detail != "" {
			fmt.Fprint(&out, " · ", s.Detail)
		}
		out.WriteByte('\n')
		if s.Problem != "" {
			fmt.Fprintf(&out, "     Unavailable · %s\n", s.Problem)
		}
		var off []string
		for _, r := range s.Rules {
			if s.On && !r.On {
				off = append(off, r.ID)
			}
		}
		// A narrow AWS preset leaves out many rules. Count those.
		if len(off) > 6 {
			fmt.Fprintf(&out, "     %d of %d rules on · list them with permit access --json\n", len(s.Rules)-len(off), len(s.Rules))
		} else if len(off) > 0 {
			fmt.Fprintf(&out, "     Off · %s\n", strings.Join(off, ", "))
		}
	}
	if risk := broker.CombinedRisk(settings.LoadAccess(home, cwd), ""); risk != "" {
		fmt.Fprintln(&out, "Warning ·", risk)
	}
	fmt.Fprintln(&out, "Change with permit access on|off ID, or open permit and press p.")
	_, err = io.WriteString(w, out.String())
	return err
}
