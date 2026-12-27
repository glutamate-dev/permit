package console

import (
	"context"
	"errors"
	"os"
	"slices"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/display"
	"github.com/glutamate-dev/permit/internal/settings"
)

// FirstSetup can suggest a shared selection only when the host has found
// no approval. Saving remains create-only, including during concurrent setup.
func FirstSetup(home, cwd string, setupOnly bool) (*Console, error) {
	p, err := settings.ReadProject(cwd)
	if errors.Is(err, settings.ErrNoProject) {
		return New(home, cwd, aws.Scope{}, setupOnly), nil
	}
	if err != nil {
		return nil, err
	}
	c := NewProject(home, cwd, aws.Scope{}, p, settings.ProjectComparison{})
	c.setupOnly = setupOnly
	return c, nil
}

// NewProject keeps repository choices separate from both the approved
// scope and the operator's editable identity fields.
func NewProject(home, cwd string, s aws.Scope, project settings.Project, review settings.ProjectComparison) *Console {
	c := &Console{home: home, cwd: cwd, Scope: s, setupOnly: true, project: &project}
	c.setupForm()
	if s.Profile != "" && review.Changed() {
		c.title, c.back = "Project changes", setupPage
		c.showLines(permissions, display.ProjectDiff(review.Accepted, review.Current))
	}
	return c
}

func (c *Console) startSetup() {
	if c.Scope.Profile == "" {
		c.saved = settings.SavedScopes(c.home)
		if len(c.saved) > 0 {
			c.page, c.pos = reuse, 0
			return
		}
	}
	c.setupForm()
}

func (c *Console) setupForm() {
	c.saved = nil
	c.pos = 0
	s := c.Scope
	c.draftPreset = s.Preset
	c.draft = [4]string{s.Profile, s.Account, s.Region, s.Cluster}
	if s.Profile != "" {
		c.draft[3] = aws.ClusterInput(s.Cluster)
	}
	c.draftProfile = s.Profile
	c.focus(0)
	c.page = setupPage
	c.hints = map[string]settings.ProfileHint{}
	c.choices = nil
	hints, err := settings.ScanAWSConfig(c.home)
	if err != nil {
		c.notice = err.Error()
		return
	}
	for _, hint := range hints {
		c.hints[hint.Name] = hint
		c.choices = append(c.choices, hint.Name)
	}
	// Never overwrite an existing scope on entry, even if the config changed.
	if s.Profile != "" {
		return
	}
	switch len(hints) {
	case 0:
		c.notice = "No profiles in ~/.aws/config · enter one manually or use Ctrl-P"
	case 1:
		c.selectProfile(hints[0].Name)
	default:
		c.showProfiles()
	}
}

func (c *Console) showProfiles() {
	c.page = chooseProfile
	c.pos = max(0, slices.Index(c.choices, c.draft[0]))
}

func (c *Console) selectProfile(name string) {
	hint := c.hints[name]
	if name != c.draftProfile {
		// Account, region and ECS scope belong to the previous selection.
		c.draft = [4]string{name, hint.Account, hint.Region, ""}
	} else {
		c.draft[0] = name
	}
	c.draftProfile = name
	c.page = setupPage
	c.pos = 0
	c.focus(1)
	if c.draft[1] != "" {
		c.focus(2)
		if c.draft[2] != "" && c.project == nil {
			c.focus(3)
		}
	}
	if hint.Name != "" {
		c.notice = "From ~/.aws/config · verify account and region"
	}
}

func (c *Console) profileChoices() []string {
	labels := make([]string, 0, len(c.choices))
	for _, name := range c.choices {
		hint := c.hints[name]
		label := name
		if hint.Region != "" {
			label += "  ·  " + hint.Region
		}
		if hint.Account != "" {
			label += "  ·  " + hint.Masked()
		}
		labels = append(labels, label)
	}
	return labels
}

func (c *Console) proposed() aws.Scope {
	if c.project != nil {
		return c.project.Apply(aws.Scope{Profile: c.draft[0], Account: c.draft[1], Region: c.draft[2]})
	}
	sel := c.Scope
	sel.Preset = c.draftPreset
	if len(c.saved) > 0 && c.pos < len(c.saved) {
		sel = c.saved[c.pos]
	}
	return aws.Scope{Preset: sel.Preset, Deny: sel.Deny, Profile: c.draft[0], Account: c.draft[1], Region: c.draft[2], Cluster: aws.LocalCluster(c.draft[3])}
}

func (c *Console) verify(s aws.Scope) {
	home := c.home
	c.busy = "Verifying account with STS"
	c.work = func(ctx context.Context) completion {
		role, err := broker.VerifyIdentity(ctx, home, s)
		return completion{role: role, err: err}
	}
}

func (c *Console) saveScope(draft aws.Scope) {
	if err := c.journal.Close(false); err != nil {
		c.notice = err.Error()
		c.journal = nil
		return
	}
	c.journal = nil
	dir := c.cwd
	if c.access.returning {
		root, err := settings.AccessRoot(c.home, c.cwd)
		if err != nil {
			c.notice = err.Error()
			return
		}
		dir = root
	}
	var s aws.Scope
	var err error
	if c.project != nil {
		s, err = settings.SaveProject(c.home, c.cwd, draft, c.Scope.Profile == "")
	} else {
		s, err = settings.SaveOrRead(c.home, dir, &draft, c.Scope.Profile == "")
	}
	if errors.Is(err, os.ErrExist) {
		c.notice = "Settings changed · reopen to review"
		return
	}
	if err != nil {
		c.notice = err.Error()
		return
	}
	c.saved = nil
	c.project = nil
	c.Scope = s
	c.catalog = s.Reads()
	c.page = browse
	c.filter = ""
	c.pos = 0
	c.events = nil
	if c.access.returning {
		c.access.returning = false
		aws, _ := settings.LookupCapability("aws")
		if c.access.want.Needs != "aws" {
			c.access.want, c.access.choice = aws, settings.Choice{}
		}
		c.switchOn()
		return
	}
	c.notice = "Account matched · saved for this checkout"
	if a, _, err := settings.ReadAccess(c.home, c.cwd); err == nil && !a.Enabled("aws") {
		c.notice = "Saved · AWS reads are off, switch them on in Permissions"
	}
	c.Ready = c.StartAfter != ""
	c.quit = c.setupOnly
}

func (c *Console) ShowDiff(r settings.Review) {
	c.title, c.back = "Changed rules", setupPage
	c.showLines(permissions, display.Diff(r.Accepted, r.Current))
}

func (c *Console) showRules() {
	d := c.Scope
	source := "checkout"
	switch c.page {
	case reuse:
		d = c.saved[c.pos]
	case review, confirm:
		d = c.proposed()
		if c.page == confirm {
			d.RoleID = c.role.ID
		}
		source = "hypothetical"
	}
	c.title, c.back = d.PresetName(), c.page
	c.showLines(permissions, display.Rules(d.Rules(source)))
}
