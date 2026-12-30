// Package request describes what an agent can ask a person for. There is one
// kind of approval for everything. It has no I/O.
package request

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/tofu"
)

type Kind string

const (
	Connect    Kind = "connect"    // let agents read with an AWS profile
	Disconnect Kind = "disconnect" // and stop that
	Allow      Kind = "allow"      // let a kind of read run without asking
	Deny       Kind = "deny"       // never run some commands
	Directory  Kind = "directory"  // plan in an OpenTofu directory
	Command    Kind = "command"    // run one aws command
	ChangeSet  Kind = "change-set" // one or more reviewed AWS changes
	Plan       Kind = "plan"       // apply one OpenTofu plan
)

type Status string

const (
	Planning  Status = "planning"
	Waiting   Status = "waiting" // for a person
	Running   Status = "running"
	Done      Status = "done"
	Failed    Status = "failed"  // and nothing changed, unless Answer says so
	Unclear   Status = "unclear" // it may have happened
	Declined  Status = "declined"
	Withdrawn Status = "withdrawn"
	Skipped   Status = "skipped" // a step the person left out
	Expired   Status = "expired"
)

const (
	// Lifetime is how long a request waits for a person.
	Lifetime = 24 * time.Hour
	// No change runs longer than this.
	longest = 35 * time.Minute
)

var ID = regexp.MustCompile(`^ap-[a-z2-7]{8}$`)

// Place is one OpenTofu directory with everything that decides what runs
// there. A person approves it as a whole.
type Place struct {
	Root   string // physical path of the checkout
	Target tofu.Target
}

// Changes is one exact plan. The configuration it was made from waits in a
// private directory.
type Changes struct {
	Place
	Variables []string `json:",omitempty"`
	ApplyWith string   `json:",omitempty"` // another connected profile
	Version   string
	Run       string // name of the private directory
	Files     string // digest of the configuration in it
	Key       []byte
	Digest    string // digest of the exact changes, made with Key
	Plan      tofu.Plan
}

type Request struct {
	ID               string
	Kind             Kind
	Status           Status
	Created, Updated time.Time
	Agent            string
	Reason           string       `json:",omitempty"`
	Profile          string       `json:",omitempty"`
	Region           string       `json:",omitempty"`
	Names            []string     `json:",omitempty"` // for Allow and Deny
	Args             []string     `json:",omitempty"` // for Command, without the login
	Target           *aws.Profile `json:",omitempty"` // the connection at submission
	Steps            []Step       `json:",omitempty"`
	Selected         []int        `json:",omitempty"` // one-based, in order, nil means all
	UndoOf           string       `json:",omitempty"`
	Place            *Place       `json:",omitempty"`
	Changes          *Changes     `json:",omitempty"`

	// Answer and Result go to the agent.
	Answer string          `json:",omitempty"`
	Result json.RawMessage `json:",omitempty"`
}

var runName = regexp.MustCompile(`^[0-9]+$`)

// Valid checks a stored request before anything is done with it.
func (r Request) Valid() bool {
	if !ID.MatchString(r.ID) || r.Status == "" || r.Created.IsZero() || r.Profile != "" && !commands.ValidProfile(r.Profile) || r.Region != "" && !commands.ValidRegion(r.Region) {
		return false
	}
	if r.Target != nil && (!r.Target.Valid() || r.Target.Name != r.Profile) {
		return false
	}
	if r.Kind != ChangeSet && (r.Steps != nil || r.Selected != nil || r.UndoOf != "") {
		return false
	}
	switch r.Kind {
	case Connect, Disconnect:
		return r.Profile != ""
	case Allow:
		return len(r.Names) > 0 && !slices.ContainsFunc(r.Names, func(n string) bool { return aws.CanAllow(n) != nil })
	case Deny:
		return len(r.Names) > 0 && !slices.ContainsFunc(r.Names, func(n string) bool { return aws.CanDeny(n) != nil })
	case Directory:
		return r.Place.valid()
	case Command:
		c, err := aws.Check(r.Args)
		return err == nil && r.Profile != "" && r.Region != "" && slices.Equal(c.Args, r.Args)
	case ChangeSet:
		return r.validSet()
	case Plan:
		c := r.Changes
		if r.Status == Planning {
			return c != nil && c.Place.valid()
		}
		return c != nil && c.Place.valid() && r.Profile != "" && (c.Run == "" || runName.MatchString(c.Run)) &&
			(r.Status != Waiting && r.Status != Running || c.Run != "" && len(c.Key) == 32 && c.Digest != "" && c.Files != "")
	}
	return false
}

func (p *Place) valid() bool {
	return p != nil && filepath.IsAbs(p.Root) && p.Target.Valid() == nil
}

// Now returns the status with time taken into account. A run that never
// reported back may have happened.
func (r Request) Now(at time.Time) Status {
	switch {
	case r.Status == Waiting && at.Sub(r.Created) > Lifetime:
		return Expired
	case r.Status == Running && at.Sub(r.Updated) > longest:
		return Unclear
	}
	return r.Status
}

// Same reports whether an agent asks for something that already waits.
func (r Request) Same(other Request) bool {
	key := func(r Request) []any {
		return []any{r.Kind, r.Profile, r.Region, r.Names, r.Args, r.Place, r.Target, r.Steps, r.UndoOf}
	}
	return r.Kind != Plan && reflect.DeepEqual(key(r), key(other))
}

// View is all that an agent learns about a request.
type View struct {
	ID     string          `json:"id"`
	Status Status          `json:"status"`
	Text   string          `json:"text"`
	Result json.RawMessage `json:"result,omitempty"`
}

func (r Request) View(at time.Time) View {
	v := View{ID: r.ID, Status: r.Now(at)}
	wait := "Continue with: permit wait " + r.ID
	switch v.Status {
	case Planning:
		v.Text = "OpenTofu is planning. " + wait
	case Waiting:
		v.Text = r.ID + " waits for the person, who reviews it by running permit in their own terminal. " + wait
		if r.Kind == Plan {
			v.Text = r.Changes.Plan.ForAgent().Text() + "\n" + r.Changes.Plan.Summary() + "\n\n" + v.Text
		}
	case Running:
		v.Text = "Approved and running. " + wait
		for i, step := range r.Steps {
			if step.Status == Running {
				v.Text = fmt.Sprintf("Running step %d of %d. %s", i+1, len(r.Steps), wait)
			}
		}
	case Withdrawn:
		v.Text = "Withdrawn. Nothing was run"
	case Expired:
		v.Text = "Nobody answered within a day. Nothing was run. Ask again if it still matters"
	case Unclear:
		v.Text = "It is unclear whether this happened. Check with a read before you ask again"
		if r.Status == Running {
			for i, step := range r.Steps {
				if step.Status == Running {
					v.Text = fmt.Sprintf("Permit lost the answer at step %d of %d. Earlier selected steps completed. Check with a read. Do not repeat this set", i+1, len(r.Steps))
				}
			}
		}
	}
	if r.Answer != "" && v.Status == r.Status {
		v.Text = r.Answer
		v.Result = r.Result
	}
	return v
}

// Over reports whether nothing more will happen to the request.
func (s Status) Over() bool {
	return s != Planning && s != Waiting && s != Running
}
