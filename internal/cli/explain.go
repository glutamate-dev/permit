package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/cli/proxy"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/display"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
)

const explainUsage = `permit explain [--json] aws SERVICE OPERATION [OPTIONS]
permit explain [--json] --account ID --region NAME [--cluster NAME] [--preset NAME] [--deny IDS] aws SERVICE OPERATION [OPTIONS]
permit explain [--json] [--grant NAME] kubectl get|describe|logs ...
permit explain [--json] [--grant NAME] mysql|redshift query < select.sql
permit explain [--json] [--grant NAME] git fetch|push REMOTE BRANCH
permit explain [--json] [--ecs CLUSTER] [--kubectl GRANT] changes propose < changes.txt

On the host select a saved checkout, a grant or hypothetical AWS settings.
Use --cluster - for listing only. A session always uses its host-selected scope.
No provider calls, grants, approvals or history. Exit 0 for allow or review,
2 for invalid usage and 3 for scope or policy denial.`

func Explain(args []string, w io.Writer) error { return ExplainInput(args, os.Stdin, w) }

func ExplainInput(args []string, in io.Reader, w io.Writer) error {
	f := flag.NewFlagSet("explain", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	asJSON := f.Bool("json", false, "")
	var s aws.Scope
	f.StringVar(&s.Account, "account", "", "")
	f.StringVar(&s.Region, "region", "", "")
	f.StringVar(&s.Cluster, "cluster", "", "")
	f.StringVar(&s.Preset, "preset", "", "")
	f.StringVar(&s.Deny, "deny", "", "")
	sel := selectGrant(f)
	if err := f.Parse(args); errors.Is(err, flag.ErrHelp) {
		_, err = fmt.Fprintln(w, explainUsage)
		return err
	} else if err != nil || f.NArg() < 2 {
		return policy.UsageError(explainUsage)
	}
	dir := ipc.ClientDir()
	explicit := false
	f.Visit(func(v *flag.Flag) {
		if v.Name != "json" && v.Name != "grant" && v.Name != "kubectl" && v.Name != "ecs" {
			explicit = true
		}
	})
	if dir != "" && (explicit || sel.explicit()) {
		return policy.Denied("Use the active session scope. Hypothetical scopes are host-only")
	}
	provider := f.Arg(0)
	cmd := f.Args()
	switch provider {
	case "aws":
		if proxy.AWSHelpRequest(cmd[1:]) {
			return policy.UsageError(explainUsage)
		}
		clean, _, err := proxy.ParseOutput(cmd[1:])
		if err != nil {
			d := policy.Decide(policy.Builtin("aws.presentation", 1), access.ActionName(cmd[1:]), "aws.presentation", "", err)
			return printPreview(w, access.Explanation{Decision: d, Offline: true}, *asJSON)
		}
		cmd = append([]string{"aws"}, clean...)
	case "kubectl", "git":
	case "mysql", "redshift", "changes":
		if cmd[1] == "query" || cmd[1] == "propose" {
			if len(cmd) != 2 || (provider == "changes") != (cmd[1] == "propose") {
				return policy.UsageError(explainUsage)
			}
			limit := int64(database.MaxSQL)
			if provider == "changes" {
				limit = changes.MaxProposalBytes
			}
			data, err := io.ReadAll(io.LimitReader(in, limit+1))
			if err != nil || int64(len(data)) > limit {
				return policy.UsageError("Input exceeds the request limit")
			}
			cmd = append(cmd, string(data))
		}
	default:
		return policy.UsageError(explainUsage)
	}
	if dir != "" {
		// Only the broker knows the effective grants. Environment hints
		// cannot expand, hide or override its decision.
		var e access.Explanation
		if err := sessionReply(dir, append([]string{"explain"}, cmd...), &e); err != nil {
			return err
		}
		action := access.ActionName(cmd)
		if provider == "aws" {
			action = access.ActionName(cmd[1:])
		}
		if !e.ValidReply(action) {
			return ipc.ErrUnavailable
		}
		return printPreview(w, e, *asJSON)
	}
	if explicit {
		if provider != "aws" || sel.explicit() {
			return policy.UsageError(explainUsage)
		}
		s.Profile, s.Cluster = "offline", aws.LocalCluster(s.Cluster)
		if s.ValidateLocal() != nil {
			return policy.UsageError(explainUsage)
		}
		return printPreview(w, explainAWS(s, cmd[1:], "hypothetical"), *asJSON)
	}
	home, cwd, err := session.LocalPaths()
	if err != nil {
		return err
	}
	if provider == "aws" && !sel.explicit() {
		return explainCheckout(home, cwd, cmd[1:], w, *asJSON)
	}
	g, err := sel.load(home, cwd, provider)
	if err != nil {
		return err
	}
	return printPreview(w, access.Explain(g.Preview(cmd, "grant")), *asJSON)
}

func sessionReply(dir string, args []string, out any) error {
	reply, err := ipc.Exchange(dir, args)
	if err != nil {
		return err
	}
	if reply.Problem != nil {
		return reply.Problem
	}
	if reply.Error != "" || len(reply.Notices) != 0 || bounded.DecodeJSON(reply.Data, out) != nil {
		return ipc.ErrUnavailable
	}
	return nil
}

func explainAWS(s aws.Scope, args []string, source string) access.Explanation {
	return access.Explain((access.Grants{AWS: &s}).Compile(args, source))
}

func explainCheckout(home, cwd string, cmd []string, w io.Writer, asJSON bool) error {
	s, err := settings.LaunchScope(home, cwd)
	if errors.Is(err, settings.ErrNoSettings) {
		return errors.New("no AWS scope for this directory. Run permit explain --help to preview a hypothetical scope")
	}
	if err != nil {
		return err
	}
	return printPreview(w, explainAWS(s, cmd, "checkout"), asJSON)
}

// The structured decision has already been printed on stdout.
type ExplainedError struct{ *policy.Problem }

func (e ExplainedError) Unwrap() error { return e.Problem }

func printPreview(w io.Writer, e access.Explanation, asJSON bool) error {
	var err error
	if asJSON {
		err = json.NewEncoder(w).Encode(e)
	} else {
		var out strings.Builder
		fmt.Fprintf(&out, "%s [%s] · %s · %s v%d · %s\n", strings.ToUpper(string(e.Effect)), e.Code, e.Action, e.ID, e.Revision, e.Source)
		fmt.Fprintf(&out, "%s · %s\n", e.Condition, e.Reason)
		if e.Scope != nil {
			display.Scope(&out, *e.Scope)
		}
		if e.PolicyDigest != "" {
			fmt.Fprintln(&out, "Effective policy", e.PolicyDigest)
		}
		if len(e.Actions) > 0 {
			fmt.Fprintln(&out, "AWS actions ·", strings.Join(e.Actions, ", "))
		}
		if len(e.Limits) > 0 {
			fmt.Fprintln(&out, "Limits ·", strings.Join(e.Limits, ", "))
		}
		if len(e.Fields) > 0 {
			fmt.Fprintln(&out, "Selected fields ·", strings.Join(e.Fields, " "))
		}
		if len(e.Names) > 0 {
			fmt.Fprintln(&out, "Recorded names ·", strings.Join(e.Names, ", "))
		}
		for _, ref := range e.Strategies {
			fmt.Fprintf(&out, "Strategy · %s v%d\n", ref.ID, ref.Revision)
		}
		if len(e.Requires) > 0 {
			fmt.Fprintln(&out, "Requires ·", strings.Join(e.Requires, ", "))
		}
		fmt.Fprintln(&out, "Next ·", e.Next)
		fmt.Fprintln(&out, "Offline preview · no provider calls · live checks still required")
		_, err = io.WriteString(w, out.String())
	}
	if err != nil || slices.Contains([]policy.Effect{policy.Allow, policy.Review}, e.Effect) {
		return err
	}
	return ExplainedError{&policy.Problem{Code: e.Code, Hint: e.Reason}}
}
