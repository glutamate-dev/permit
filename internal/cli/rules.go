package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/cli/proxy"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/display"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
)

func loadGrant(home, name, provider string) (access.Grants, error) {
	var g access.Grants
	if !policy.GrantName.MatchString(name) {
		return g, policy.UsageError("Select a host grant with --grant NAME")
	}
	switch provider {
	case "kubectl":
		k, err := settings.LoadKube(home, name)
		g.Kubernetes = &k
		return g, err
	case "git":
		grant, err := settings.LoadGit(home, name)
		g.Git = &grant
		return g, err
	case "mysql", "redshift":
		d, err := settings.LoadDatabase(database.Kind(provider), home, name)
		if err != nil {
			return g, err
		}
		return g.WithDatabase(&d), nil
	}
	return g, policy.UsageError("Expected kubectl, git, mysql or redshift after --grant NAME")
}

// checkoutAccess loads the saved switches. If AWS is the only thing that is
// on and its scope is unusable, that error is more helpful than no rules.
func checkoutAccess(home, cwd string) (access.Grants, error) {
	a, _, err := settings.ReadAccess(home, cwd)
	if err != nil {
		return access.Grants{}, err
	}
	if slices.Equal(a.On, []string{"aws"}) {
		if _, err := settings.LaunchScope(home, cwd); err != nil {
			return access.Grants{}, err
		}
	}
	return settings.LoadAccess(home, cwd), nil
}

const rulesUsage = `permit rules [--json] [--diff] [--grant NAME kubectl|mysql|redshift|git]
permit rules [--json] --project [--diff]
permit rules [--json] --preset ecs-diagnostics|aws-metadata [--cluster NAME] [--deny IDS]

Show the effective checkout or session permissions. On the host, --diff compares
saved approvals with the installed definitions. A preset preview grants nothing.
Change permissions with permit access.`

func Rules(args []string, w io.Writer) error {
	f := flag.NewFlagSet("rules", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	asJSON := f.Bool("json", false, "")
	project := f.Bool("project", false, "")
	diff := f.Bool("diff", false, "")
	preset := f.String("preset", "", "")
	cluster := f.String("cluster", "", "")
	deny := f.String("deny", "", "")
	grant := f.String("grant", "", "")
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
		snap, err := proxy.SessionRules(dir)
		if err != nil {
			return err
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
		if *diff || *grant != "" || f.NArg() != 0 || err != nil {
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
	return hostRules(home, cwd, *grant, f.Arg(0), *diff, *asJSON, w)
}

func hostRules(home, cwd, grant, provider string, diff, asJSON bool, w io.Writer) error {
	var review settings.Review
	var err error
	switch {
	case provider == "" && grant == "" && !diff:
		g, err := checkoutAccess(home, cwd)
		if err != nil {
			return err
		}
		return printRules(w, g.Rules("checkout"), asJSON)
	case provider == "" && grant == "":
		_, review, err = settings.ReviewCheckout(home, cwd)
	case grant != "":
		review, err = settings.ReviewGrant(home, provider, grant)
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
