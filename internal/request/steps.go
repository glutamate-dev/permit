package request

import (
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/aws/commands"
)

const MaxSteps = 32

// Step is one exact change in an ordered request. Only the broker fills in the
// preview. Status is empty until the person answers.
type Step struct {
	Args    []string  `json:",omitempty"`
	Edit    *TaskEdit `json:",omitempty"`
	Preview *Preview  `json:",omitempty"`
	Status  Status    `json:",omitempty"`
	// For a service update using the preceding task revision, AWS chooses
	// the revision number only after registration. Save the verified state
	// separately so the review is never rewritten.
	Confirmed string `json:",omitempty"`
}

// Preview holds the review and fingerprints of the relevant configuration.
// Undo is an inverse command, only for settings we can restore without copying
// secrets into the request. An inverse always needs another review.
type Preview struct {
	Subject  string
	Lines    []string
	Before   string
	After    string
	Previous string   `json:",omitempty"` // masked settings for the person's details view
	Undo     []string `json:",omitempty"`
}

// TaskEdit copies an existing task definition. It describes only the change,
// never the rest of the definition.
type TaskEdit struct {
	Source, Container string
	Variable          string `json:",omitempty"` // empty for an image change
	Value             string
}

var (
	taskSource    = regexp.MustCompile(`^(arn:aws[a-z-]*:ecs:[a-z0-9-]+:[0-9]{12}:task-definition/)?[a-zA-Z0-9_-]{1,255}(:[1-9][0-9]*)?$`)
	containerName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,255}$`)
	variableName  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
	imageName     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:/#-]{0,254}(@sha256:[a-fA-F0-9]{64})?$`)
)

func (e TaskEdit) Valid() bool {
	if !taskSource.MatchString(e.Source) || !containerName.MatchString(e.Container) ||
		len(e.Value) > 8192 || strings.ContainsFunc(e.Value, func(c rune) bool { return !unicode.IsPrint(c) }) {
		return false
	}
	if e.Variable != "" {
		return variableName.MatchString(e.Variable)
	}
	return imageName.MatchString(e.Value) && !strings.Contains(e.Value, "://")
}

func (s Step) Operation() commands.Command {
	args := s.Args
	if s.Edit != nil {
		args = []string{"ecs", "register-task-definition"}
	}
	c, _ := commands.Lookup(args)
	return c
}

// UsesPrevious is the only link between steps. No arbitrary argument or
// response field is ever substituted.
func (s Step) UsesPrevious() bool {
	return s.Operation().Name == "ecs update-service" && slices.Contains(s.Args, "--task-definition=@previous")
}

func (r Request) validSet() bool {
	if r.Target == nil || r.Region == "" || r.Args != nil || r.Place != nil || r.Changes != nil || r.Names != nil ||
		len(r.Steps) == 0 || len(r.Steps) > MaxSteps || r.UndoOf != "" && !ID.MatchString(r.UndoOf) || !r.ValidSelection() {
		return false
	}
	unapproved := r.Status == Waiting || r.Status == Declined || r.Status == Withdrawn
	if unapproved && r.Selected != nil || !unapproved && !slices.Contains([]Status{Running, Done, Failed, Unclear}, r.Status) {
		return false
	}
	stopped := false
	for n, step := range r.Steps {
		skipped := !r.Includes(n + 1)
		if unapproved && step.Status != "" || skipped != (step.Status == Skipped) {
			return false
		}
		if (step.Confirmed != "") != (step.UsesPrevious() && step.Status == Done) {
			return false
		}
		switch step.Status {
		case Skipped:
		case "":
			if r.Status == Done {
				return false
			}
			stopped = true
		case Done, Failed, Unclear, Running:
			if stopped || step.Status != Done && step.Status != r.Status {
				return false
			}
			stopped = step.Status != Done
		default:
			return false
		}
		if step.Preview != nil && (step.Preview.Subject == "" || step.Preview.Before == "" || step.Preview.After == "") {
			return false
		}
		if step.Preview != nil && step.Preview.Undo != nil {
			undo, err := aws.Check(step.Preview.Undo)
			if err != nil || !slices.Equal(undo.Args, step.Preview.Undo) || undo.Name != step.Operation().Name || step.Edit != nil {
				return false
			}
		}
		if step.Edit != nil {
			if step.Args != nil || !step.Edit.Valid() || step.Preview == nil {
				return false
			}
			continue
		}
		c, err := aws.Check(step.Args)
		if err != nil || !c.Class.Changes() || !slices.Equal(c.Args, step.Args) {
			return false
		}
	}
	return true
}

// ValidSelection forbids adding, repeating or reordering steps at approval.
func (r Request) ValidSelection() bool {
	prev := 0
	for _, i := range r.Selected {
		if i <= prev || i > len(r.Steps) {
			return false
		}
		prev = i
	}
	for n, step := range r.Steps {
		if step.UsesPrevious() && (n == 0 || r.Steps[n-1].Edit == nil || r.Includes(n+1) && !r.Includes(n)) {
			return false
		}
	}
	return r.Selected == nil || prev > 0
}

func (r Request) Includes(number int) bool {
	return r.Selected == nil || slices.Contains(r.Selected, number)
}
