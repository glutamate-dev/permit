package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/trail"
)

const ReconcileUsage = "permit reconcile [--since 7d] [--focus] [--pipeline ROLE,...] [--region NAME,...] [--profile NAME --account ID --region NAME,...] [--json]"

// globalRegion records changes to IAM and other services without a region.
const globalRegion = "us-east-1"

var iamName = regexp.MustCompile(`^[\w+=.@-]{1,64}$`)

type reconcileOptions struct {
	since            time.Duration
	regions          []string
	pipelines        []string
	profile, account string
	json, focus      bool
}

func parseReconcile(args []string) (reconcileOptions, error) {
	var o reconcileOptions
	var since, regions, pipelines string
	fs := flag.NewFlagSet("reconcile", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&since, "since", "7d", "")
	fs.StringVar(&regions, "region", "", "")
	fs.StringVar(&pipelines, "pipeline", "", "")
	fs.StringVar(&o.profile, "profile", "", "")
	fs.StringVar(&o.account, "account", "", "")
	fs.BoolVar(&o.json, "json", false, "")
	fs.BoolVar(&o.focus, "focus", false, "")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	usage := errors.New(ReconcileUsage)
	var err error
	if o.since, err = window(since); err != nil {
		return o, err
	}
	if regions != "" {
		o.regions = strings.Split(regions, ",")
	}
	for i, r := range o.regions {
		if len(r) > 64 || !aws.RegionName.MatchString(r) || slices.Contains(o.regions[:i], r) {
			return o, usage
		}
	}
	if pipelines != "" {
		o.pipelines = strings.Split(pipelines, ",")
	}
	if slices.ContainsFunc(o.pipelines, func(name string) bool { return !iamName.MatchString(name) }) {
		return o, usage
	}
	explicit := o.profile != "" || o.account != ""
	if fs.NArg() != 0 || explicit && (o.profile == "" || o.account == "" || len(o.regions) == 0) {
		return o, usage
	}
	return o, nil
}

// window accepts Go durations and whole days. CloudTrail keeps 90 days.
func window(text string) (time.Duration, error) {
	d, err := time.ParseDuration(text)
	if days, ok := strings.CutSuffix(text, "d"); ok {
		var n int
		if n, err = strconv.Atoi(days); err == nil && n <= 90 {
			d = time.Duration(n) * 24 * time.Hour
		}
	}
	if err != nil || d <= 0 || d > 90*24*time.Hour {
		return 0, errors.New("--since takes a time such as 12h or 30d, up to 90d")
	}
	return d, nil
}

func reconcile(args []string, w, status io.Writer) error {
	o, err := parseReconcile(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(w, ReconcileUsage)
		return nil
	} else if err != nil {
		return err
	}
	home, cwd, err := session.LocalPaths()
	if err != nil {
		return err
	}
	var s aws.Scope
	if o.profile != "" {
		s = aws.Scope{Profile: o.profile, Account: o.account, Region: o.regions[0]}
	} else if s, err = settings.LaunchScope(home, cwd); err != nil {
		return err
	}
	if o.regions == nil {
		o.regions = slices.Compact([]string{s.Region, globalRegion})
	}
	if err = s.ValidateLocal(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	until := time.Now().UTC().Truncate(time.Second)
	since := until.Add(-o.since)
	fmt.Fprintf(status, "Reading recorded changes from CloudTrail in %s\n", strings.Join(o.regions, ", "))
	var operations []string
	if o.focus {
		operations = trail.Operations
	}
	events, coverage, err := broker.RecordedChanges(ctx, home, s, o.regions, operations, since, until, func(total int) {
		fmt.Fprintf(status, "\r  %d changes so far", total)
	})
	fmt.Fprintln(status)
	if err != nil {
		return err
	}
	suffix := s.Account[8:]
	writes, unreadable, err := broker.SentWrites(home, s.Account, since)
	if err != nil {
		return err
	}
	report := trail.Reconcile(trail.Report{
		Account: suffix, Since: since, Until: until, Regions: coverage,
		History: until.Add(-audit.Lifetime), UnreadableHistory: unreadable, Pipelines: o.pipelines,
	}, events, writes)
	if o.json {
		err = json.NewEncoder(w).Encode(report)
	} else {
		_, err = io.WriteString(w, report.Text())
	}
	if err == nil && slices.ContainsFunc(coverage, func(c trail.Coverage) bool { return !c.Complete }) {
		return errors.New("The report is incomplete. See the regions at the top")
	}
	return err
}
