package trail

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Settle is how long CloudTrail may take to deliver an event. A younger
// change cannot be called missing yet.
const Settle = 20 * time.Minute

// slack absorbs clock differences between this Mac and AWS.
const slack = time.Minute

// Write is one ECS update that Permit's history says it sent.
type Write struct {
	Change  string    `json:"change"`
	Request string    `json:"request"`
	Region  string    `json:"region"`
	Cluster string    `json:"cluster"`
	Name    string    `json:"name"`
	From    time.Time `json:"from"`
	Until   time.Time `json:"until"`
	// Accepted is false when Permit never received a reply.
	Accepted bool `json:"accepted"`
}

// Match links a write to the CloudTrail event that fits it. The link is an
// inference from service, cluster, region and time. CloudTrail does not
// carry the ID of the change set.
type Match struct {
	Write
	Event string `json:"event"`
}

// Coverage states how much of the window one region's lookup reached.
type Coverage struct {
	Region     string    `json:"region"`
	Since      time.Time `json:"since"` // the oldest moment covered
	Complete   bool      `json:"complete"`
	Problem    string    `json:"problem,omitempty"`
	Unreadable int       `json:"unreadable,omitempty"`
	// Operations counts the names looked up. Zero means every change.
	Operations int   `json:"operations,omitempty"`
	Cuts       []Cut `json:"cuts,omitempty"`
}

// reaches reports whether the lookup would have returned this write's event.
func (c Coverage) reaches(w Write) bool {
	since := c.Since
	for _, cut := range c.Cuts {
		if cut.Operation == "UpdateService" {
			since = cut.Since
		}
	}
	return c.Region == w.Region && c.Unreadable == 0 && !w.From.Add(-slack).Before(since)
}

type Report struct {
	Account string    `json:"accountSuffix"`
	Since   time.Time `json:"since"`
	Until   time.Time `json:"until"`
	// History is the oldest moment that Permit's own records can reach.
	History           time.Time `json:"historySince"`
	UnreadableHistory int       `json:"unreadableHistory,omitempty"`
	// Pipelines are IAM roles and users that the operator says belong to CI.
	Pipelines []string `json:"pipelines,omitempty"`

	Regions   []Coverage `json:"regions"`
	Planned   []Match    `json:"planned"`
	Unplanned []Event    `json:"unplanned"`
	Missing   []Write    `json:"missing"`
	Unsettled []Write    `json:"unsettled"` // no reply and no event
	Unchecked []Write    `json:"unchecked"`
	Failed    []Event    `json:"failed"`
	SignIns   int        `json:"signIns"`
	AppUsers  int        `json:"appUsers"`
	Reads     int        `json:"reads"`
}

// Reconcile sorts every event into exactly one list and every write into
// planned, missing, unsettled or unchecked.
func Reconcile(r Report, events []Event, writes []Write) Report {
	r.Planned, r.Unplanned, r.Failed = []Match{}, []Event{}, []Event{}
	r.Missing, r.Unsettled, r.Unchecked = []Write{}, []Write{}, []Write{}
	writes = slices.Clone(writes)
	slices.SortFunc(writes, func(a, b Write) int { return b.From.Compare(a.From) })
	seen := map[string]bool{}
	events = slices.DeleteFunc(slices.Clone(events), func(e Event) bool {
		again := seen[e.ID]
		seen[e.ID] = true
		return again
	})
	slices.SortFunc(events, func(a, b Event) int { return b.At.Compare(a.At) })
	for i, e := range events {
		// A person in the console, a marked agent and OpenTofu keep their origin
		// even when they use the pipeline's role.
		if slices.Contains(r.Pipelines, e.principal) && (e.Origin == CLI || e.Origin == SDK || e.Origin == Workload) {
			events[i].Origin = Pipeline
		}
	}
	used := make([]bool, len(writes))
	matched := map[string]int{}
	// Events that carry Permit's app ID choose first.
	for _, own := range []bool{true, false} {
		for _, e := range events {
			if (e.Origin == Permit) != own || e.Error != "" {
				continue
			}
			for i, w := range writes {
				if !used[i] && w.fits(e) {
					used[i], matched[e.ID] = true, i
					break
				}
			}
		}
	}
	for _, e := range events {
		i, planned := matched[e.ID]
		switch {
		case e.left == signIn:
			r.SignIns++
		case e.left == appUser:
			r.AppUsers++
		case e.left == readOp:
			r.Reads++
		case e.Error != "":
			r.Failed = append(r.Failed, e)
		case planned:
			r.Planned = append(r.Planned, Match{writes[i], e.ID})
		default:
			r.Unplanned = append(r.Unplanned, e)
		}
	}
	for i, w := range writes {
		if used[i] {
			continue
		}
		covered := slices.ContainsFunc(r.Regions, func(c Coverage) bool { return c.reaches(w) })
		switch {
		case !covered || !w.Until.Before(r.Until.Add(-Settle)):
			r.Unchecked = append(r.Unchecked, w)
		case w.Accepted:
			r.Missing = append(r.Missing, w)
		default:
			r.Unsettled = append(r.Unsettled, w)
		}
	}
	return r
}

func (w Write) fits(e Event) bool {
	return e.Service == "ecs" && e.Action == "UpdateService" && (e.Origin == Permit || e.Origin == CLI) &&
		e.Region == w.Region && e.cluster == w.Cluster && e.target == w.Name &&
		!e.At.Before(w.From.Add(-slack)) && !e.At.After(w.Until.Add(slack))
}

// Direct origins are people, agents and scripts that changed AWS without a
// file describing the result. The others are automation.
var sections = []struct {
	title   string
	origins []Origin
	detail  bool
}{
	{"Changed directly, outside OpenTofu and Permit", []Origin{Agent, Console, CLI, SDK}, true},
	{"Sent by Permit, but not in this Mac's history", []Origin{Permit}, true},
	{"Changed by pipelines", []Origin{Pipeline}, true},
	{"Changed by infrastructure code", []Origin{OpenTofu, CloudFormation}, true},
	{"Changed by AWS services and running workloads", []Origin{Service, Workload}, false},
}

var labels = map[Origin]string{
	Agent: "Coding agent", Permit: "Permit", Console: "AWS console", CLI: "AWS CLI, by a person or script", SDK: "SDK or another tool",
	Pipeline: "CI pipeline", OpenTofu: "OpenTofu or Terraform", CloudFormation: "CloudFormation", Workload: "Workload", Service: "AWS service",
}

const maxRows = 12

// Pipelines and SDKs number their sessions. One row covers all runs.
var runNumber = regexp.MustCompile(`[0-9]{6,}`)

type row struct {
	who, action string
	count       int
	last        time.Time
	names       []string
}

func (r Report) Text() string {
	var out strings.Builder
	const stamp = "02 Jan 15:04"
	fmt.Fprintf(&out, "Permit · AWS changes in account …%s · %s to %s UTC\n", r.Account, r.Since.UTC().Format(stamp), r.Until.UTC().Format(stamp))
	for _, c := range r.Regions {
		fmt.Fprintf(&out, "  %s · ", c.Region)
		if c.Operations > 0 {
			fmt.Fprintf(&out, "only %d selected operations · ", c.Operations)
		}
		switch {
		case c.Complete:
			out.WriteString("complete")
		case !c.Since.Before(r.Until):
			fmt.Fprintf(&out, "NOT CHECKED · %s", c.Problem)
		case len(c.Cuts) > 0:
			out.WriteString("INCOMPLETE, too many events for")
			for i, cut := range c.Cuts {
				if i > 0 {
					out.WriteByte(',')
				}
				fmt.Fprintf(&out, " %s before %s", cut.Operation, cut.Since.UTC().Format(stamp))
			}
		default:
			fmt.Fprintf(&out, "INCOMPLETE, covers changes since %s · %s", c.Since.UTC().Format(stamp), c.Problem)
		}
		if c.Unreadable > 0 {
			fmt.Fprintf(&out, " · %d unreadable records left out", c.Unreadable)
		}
		out.WriteByte('\n')
	}
	if r.UnreadableHistory > 0 {
		fmt.Fprintf(&out, "  Warning · %d of Permit's session files are damaged. Their changes may not be matched\n", r.UnreadableHistory)
	}
	if r.Since.Before(r.History) {
		fmt.Fprintf(&out, "  Permit's own history starts %s. Earlier changes it made cannot be matched\n", r.History.UTC().Format(stamp))
	}
	for _, s := range sections {
		total := 0
		for _, e := range r.Unplanned {
			if slices.Contains(s.origins, e.Origin) {
				total++
			}
		}
		if total == 0 && s.origins[0] == Permit {
			continue
		}
		fmt.Fprintf(&out, "\n%s · %d\n", s.title, total)
		for _, o := range s.origins {
			r.writeOrigin(&out, o, s.detail)
		}
	}
	fmt.Fprintf(&out, "\nPlanned in Permit · %d\n", len(r.Planned))
	for _, m := range r.Planned {
		fmt.Fprintf(&out, "  %s  %s · ecs %s · likely match by service, cluster and time\n", m.From.UTC().Format(stamp), m.Change, m.Name)
	}
	for _, list := range []struct {
		title  string
		writes []Write
	}{
		{"MISSING from CloudTrail although AWS accepted them", r.Missing},
		{"No reply reached Permit, and CloudTrail has no record", r.Unsettled},
		{"Not checked, too recent or outside the covered regions and times", r.Unchecked},
	} {
		if len(list.writes) == 0 {
			continue
		}
		fmt.Fprintf(&out, "\n%s · %d\n", list.title, len(list.writes))
		for _, w := range list.writes {
			fmt.Fprintf(&out, "  %s  %s · ecs %s · %s\n", w.From.UTC().Format(stamp), w.Change, w.Name, w.Region)
		}
	}
	fmt.Fprintf(&out, "\nLeft out · %d failed attempts · %d sign-ins and role sessions · %d logins of app users · %d reads that AWS marks as changes\n",
		len(r.Failed), r.SignIns, r.AppUsers, r.Reads)
	out.WriteString("Origins rely on what each client reports. Other regions and data events, such as S3 object writes, are not covered. Use --json for every change.\n")
	return out.String()
}

func (r Report) writeOrigin(out *strings.Builder, o Origin, detail bool) {
	const stamp = "02 Jan 15:04"
	var rows []*row
	index := map[[2]string]*row{}
	total := 0
	for _, e := range r.Unplanned {
		if e.Origin != o {
			continue
		}
		total++
		who := runNumber.ReplaceAllString(e.Who, "*")
		if e.Tool != "" {
			who = e.Tool + " as " + who
		}
		key := [2]string{who, e.Service + " " + e.Action}
		g := index[key]
		if g == nil {
			// Events are sorted, so the first one is the latest.
			g = &row{who: who, action: key[1], last: e.At}
			index[key] = g
			rows = append(rows, g)
		}
		g.count++
		for _, name := range e.Resources {
			if !slices.Contains(g.names, name) {
				g.names = append(g.names, name)
			}
		}
	}
	if total == 0 {
		return
	}
	fmt.Fprintf(out, "  %s · %d\n", labels[o], total)
	if !detail {
		return
	}
	slices.SortStableFunc(rows, func(a, b *row) int { return b.count - a.count })
	for i, g := range rows {
		if i == maxRows {
			fmt.Fprintf(out, "    and %d more kinds of change\n", len(rows)-maxRows)
			break
		}
		fmt.Fprintf(out, "    %4d × %s · %s · last %s", g.count, g.action, g.who, g.last.Format(stamp))
		for j, name := range g.names {
			if j == 2 {
				fmt.Fprintf(out, " +%d", len(g.names)-2)
				break
			}
			fmt.Fprintf(out, " · %s", short(name))
		}
		out.WriteByte('\n')
	}
}

// short drops the account and path from an ARN.
func short(name string) string {
	if strings.HasPrefix(name, "arn:") {
		name = name[strings.LastIndex(name, ":")+1:]
	}
	return lastSegment(name)
}
