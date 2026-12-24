package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/display"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
)

type selector struct{ grant, ecs, kube string }

func selectGrant(f *flag.FlagSet) *selector {
	s := &selector{}
	f.StringVar(&s.grant, "grant", "", "saved provider grant")
	f.StringVar(&s.ecs, "ecs", "", "pinned ECS cluster for a change session")
	f.StringVar(&s.kube, "kubectl", "", "Kubernetes grant for a change session")
	return s
}

func (s selector) explicit() bool { return s.grant != "" || s.ecs != "" || s.kube != "" }

func (s selector) load(home, cwd, provider string) (access.Grants, error) {
	var g access.Grants
	if provider == "changes" && (s.ecs != "" || s.kube != "") && s.grant == "" {
		g.Changes = true
		if s.ecs != "" {
			a, err := settings.LaunchScope(home, cwd)
			if err != nil {
				return g, err
			}
			a, err = a.PinECS(s.ecs)
			if err != nil {
				return g, err
			}
			g.AWS = &a
		}
		if s.kube != "" {
			k, err := settings.LoadKube(home, s.kube)
			if err != nil {
				return g, err
			}
			g.Kubernetes = &k
		}
		return g, nil
	}
	if s.ecs != "" || s.kube != "" || !policy.GrantName.MatchString(s.grant) {
		return g, policy.UsageError("Select a host grant with --grant NAME, or --ecs and/or --kubectl for changes")
	}
	switch provider {
	case "kubectl":
		k, err := settings.LoadKube(home, s.grant)
		g.Kubernetes = &k
		return g, err
	case "git":
		grant, err := settings.LoadGit(home, s.grant)
		g.Git = &grant
		return g, err
	case "mysql", "redshift":
		d, err := settings.LoadDatabase(database.Kind(provider), home, s.grant)
		g.Database = &d
		return g, err
	}
	return g, policy.UsageError("Expected kubectl, git, mysql or redshift after --grant NAME")
}

const rulesUsage = `permit rules [--json] [--diff] [--grant NAME kubectl|mysql|redshift|git]
permit rules [--json] --project [--diff]
permit rules [--json] --preset ecs-diagnostics|aws-metadata [--cluster NAME] [--deny IDS]
permit rules [--json] [--ecs CLUSTER] [--kubectl GRANT] changes

Show the effective checkout or session permissions. On the host, --diff compares
saved approvals with the installed definitions. A preset preview grants nothing.`

func Rules(args []string, w io.Writer) error {
	f := flag.NewFlagSet("rules", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	asJSON := f.Bool("json", false, "")
	project := f.Bool("project", false, "")
	diff := f.Bool("diff", false, "")
	preset := f.String("preset", "", "")
	cluster := f.String("cluster", "", "")
	deny := f.String("deny", "", "")
	sel := selectGrant(f)
	if err := f.Parse(args); errors.Is(err, flag.ErrHelp) {
		_, err = fmt.Fprintln(w, rulesUsage)
		return err
	} else if err != nil || f.NArg() > 1 {
		return policy.UsageError(rulesUsage)
	}
	if dir := ipc.ClientDir(); dir != "" {
		overrides := false
		f.Visit(func(opt *flag.Flag) {
			if opt.Name != "json" {
				overrides = true
			}
		})
		if f.NArg() != 0 || overrides {
			return policy.Denied("Only active session rules are available")
		}
		var snap policy.Snapshot
		if err := sessionReply(dir, []string{"rules"}, &snap); err != nil {
			return err
		}
		if !validRulesReply(snap) {
			return ipc.ErrUnavailable
		}
		return printRules(w, snap, *asJSON)
	}
	if *project {
		conflict := f.NArg() != 0
		f.Visit(func(opt *flag.Flag) {
			if opt.Name != "project" && opt.Name != "diff" && opt.Name != "json" {
				conflict = true
			}
		})
		if conflict {
			return policy.UsageError(rulesUsage)
		}
		if !*diff {
			p, err := settings.ReadProject(".")
			if err != nil {
				return err
			}
			return printRules(w, p.Apply(aws.Scope{}).Rules("hypothetical"), *asJSON)
		}
		home, cwd, err := session.LocalPaths()
		if err != nil {
			return err
		}
		return projectDiff(home, cwd, w, *asJSON)
	}
	if *preset != "" {
		s, err := aws.Selection(*preset, *cluster, *deny)
		if *diff || sel.explicit() || f.NArg() != 0 || err != nil {
			return policy.UsageError(rulesUsage)
		}
		return printRules(w, s.Rules("hypothetical"), *asJSON)
	}
	if *cluster != "" || *deny != "" {
		return policy.UsageError(rulesUsage)
	}
	home, cwd, err := session.LocalPaths()
	if err != nil {
		return err
	}
	return hostRules(home, cwd, *sel, f.Arg(0), *diff, *asJSON, w)
}

func hostRules(home, cwd string, s selector, provider string, diff, asJSON bool, w io.Writer) error {
	var review settings.Review
	var err error
	switch {
	case provider == "" && !s.explicit():
		if !diff {
			scope, err := settings.LaunchScope(home, cwd)
			if err != nil {
				return err
			}
			return printRules(w, scope.Rules("checkout"), asJSON)
		}
		_, review, err = settings.ReviewCheckout(home, cwd)
	case provider == "changes" && !diff:
		grants, e := s.load(home, cwd, provider)
		if e != nil {
			return e
		}
		return printRules(w, grants.Rules("grant"), asJSON)
	case s.grant != "" && s.ecs == "" && s.kube == "":
		review, err = settings.ReviewGrant(home, provider, s.grant)
	default:
		return policy.UsageError(rulesUsage)
	}
	if err != nil {
		return err
	}
	if diff {
		return printDiff(w, review, asJSON)
	}
	if review.Changed() {
		return settings.ErrChanged
	}
	return printRules(w, review.Current, asJSON)
}

func validRulesReply(s policy.Snapshot) bool {
	return s.Scope.Source == "session" && s.Scope.Account == "" && !s.Scope.RolePinned && s.Valid()
}

func printRules(w io.Writer, s policy.Snapshot, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(w).Encode(struct {
			policy.Snapshot
			Digest string `json:"digest"`
		}{s, s.Digest()})
	}
	_, err := io.WriteString(w, display.Rules(s))
	return err
}

func projectDiff(home, cwd string, w io.Writer, asJSON bool) error {
	p, err := settings.ReadProject(cwd)
	if err != nil {
		return err
	}
	_, review, err := settings.ProjectReview(home, cwd, p)
	if err != nil {
		return err
	}
	if asJSON {
		out := diffDetails(review.Review)
		out["requiresApproval"] = review.RequiresApproval
		return json.NewEncoder(w).Encode(out)
	}
	status := "Within the approved project scope · no approval needed"
	if review.RequiresApproval {
		status = "Project approval required · run permit setup --project"
	}
	if _, err := fmt.Fprintln(w, status); err != nil {
		return err
	}
	if !review.Changed() {
		return nil
	}
	_, err = io.WriteString(w, display.ProjectDiff(review.Accepted, review.Current))
	return err
}

func diffDetails(r settings.Review) map[string]any {
	return map[string]any{
		"changed": r.Changed(), "differences": policy.Diff(r.Accepted, r.Current),
		"accepted": r.Accepted.Digest(), "current": r.Current.Digest(),
		"acceptedScope": r.Accepted.Scope, "currentScope": r.Current.Scope,
		"acceptedExclusions": r.Accepted.Excluded, "currentExclusions": r.Current.Excluded,
	}
}

func printDiff(w io.Writer, r settings.Review, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(w).Encode(diffDetails(r))
	}
	if !r.Changed() {
		_, err := fmt.Fprintln(w, "No changes to the accepted rules.")
		return err
	}
	_, err := io.WriteString(w, display.Diff(r.Accepted, r.Current))
	return err
}

func policyTemplate(args []string, w io.Writer) error {
	const usage = "permit policy --region NAME [--preset NAME] [--cluster NAME] [--deny IDS]"
	fs := flag.NewFlagSet("policy", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	region := fs.String("region", "", "")
	preset := fs.String("preset", aws.Diagnostics, "")
	cluster := fs.String("cluster", "", "")
	deny := fs.String("deny", "", "")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		_, err = fmt.Fprintln(w, usage)
		return err
	} else if err != nil || fs.NArg() != 0 || *region == "" {
		return policy.UsageError(usage)
	}
	s, err := aws.Selection(*preset, *cluster, *deny)
	if err != nil {
		return err
	}
	return s.WritePolicy(w, *region)
}
