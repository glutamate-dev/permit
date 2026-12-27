package console

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/gdamore/tcell/v2"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
)

// accessState belongs to the Permissions pages. Every change is saved right
// away, so there is no draft that could differ from what agents may do.
type accessState struct {
	rows   []settings.Switch
	row    int
	want   settings.Capability // being switched on
	choice settings.Choice
	names  []string // saved grants to choose from
	kind   string   // what the form creates
	fields []formField
	// returning is set while the AWS setup was opened from here.
	returning bool
}

type formField struct{ label, hint, value string }

const newGrant = "New grant …"

// NewPermissions opens the console where access is chosen. No provider is
// required, so this also works without an AWS scope.
func NewPermissions(home, cwd string) *Console {
	c := &Console{home: home, cwd: cwd}
	c.openAccess()
	return c
}

// FirstAccess runs before the first launch in a checkout.
func FirstAccess(home, cwd, agent string) (*Console, error) {
	c, err := FirstSetup(home, cwd, true)
	if err != nil {
		return nil, err
	}
	if c.project == nil {
		c = NewPermissions(home, cwd)
	}
	c.StartAfter = agent
	return c, nil
}

func (c *Console) openAccess() {
	c.page, c.scroll = accessPage, 0
	c.refreshAccess()
}

func (c *Console) refreshAccess() {
	rows, err := settings.Switches(c.home, c.cwd)
	c.access.rows = rows
	if err != nil {
		c.notice = "Saved permissions are unreadable · x resets them to AWS reads"
	}
	c.access.row = max(0, min(c.access.row, len(rows)-1))
}

// base is the page behind all others.
func (c *Console) base() string {
	if c.Scope.Profile == "" {
		c.refreshAccess()
		return accessPage
	}
	return browse
}

func (c *Console) accessKey(k *tcell.EventKey, h int) bool {
	key, r := k.Key(), k.Rune()
	if key != tcell.KeyRune {
		r = 0
	}
	back := key == tcell.KeyEscape || r == 'q'
	step := max(1, h-10)
	a := &c.access
	switch c.page {
	case accessPage:
		c.accessListKey(key, r, k, step)
	case accessRules:
		rules := a.rows[a.row].Rules
		if back {
			c.openAccess()
			return true
		}
		if r == ' ' || key == tcell.KeyEnter {
			c.toggleRule(rules[c.scroll])
			return true
		}
		c.scroll = navigate(k, c.scroll, len(rules), step)
	case consentPage:
		if back {
			c.openAccess()
		} else if r == 'y' {
			c.switchOn()
		}
	case pickPage:
		if back {
			c.openAccess()
			return true
		}
		if key == tcell.KeyEnter {
			if a.names[c.scroll] == newGrant {
				c.openForm(a.kind)
				return true
			}
			a.choice.Grant = a.names[c.scroll]
			c.switchOn()
			return true
		}
		c.scroll = navigate(k, c.scroll, len(a.names), step)
	case formPage:
		c.formKey(key, k)
	default:
		return false
	}
	return true
}

func (c *Console) accessListKey(key tcell.Key, r rune, k *tcell.EventKey, step int) {
	a := &c.access
	switch {
	case r == 'q' || key == tcell.KeyEscape && (c.StartAfter != "" || c.Scope.Profile == ""):
		c.quit = true
	case key == tcell.KeyEscape:
		c.page = browse
	case r == 'x' && len(a.rows) == 0:
		if err := settings.ResetAccess(c.home, c.cwd); err != nil {
			c.notice = err.Error()
			return
		}
		c.refreshAccess()
	case len(a.rows) == 0:
	case r == 'l' && c.StartAfter != "":
		c.Ready, c.quit = true, true
	case r == 'l':
		c.page, c.scroll = launch, 0
	case r == 's':
		a.want, _ = settings.LookupCapability("aws")
		a.choice = settings.Choice{}
		c.accessSetup()
	case r == 'g' && a.rows[a.row].Kind != "":
		row := a.rows[a.row]
		a.want, a.choice = row.Capability, settings.Choice{}
		c.pick(row.Kind, settings.UsableGrants(c.home, c.cwd, row.Kind))
	case key == tcell.KeyEnter && len(a.rows[a.row].Rules) > 0:
		c.page, c.scroll = accessRules, 0
	case r == ' ' || key == tcell.KeyEnter:
		row := a.rows[a.row]
		if row.On {
			if err := settings.SwitchOff(c.home, c.cwd, []string{row.ID}); err != nil {
				c.notice = err.Error()
				return
			}
			c.refreshAccess()
			c.notice = "Off · applies to running sessions at their next request"
			return
		}
		a.want, a.choice = row.Capability, settings.Choice{}
		if row.Warning != "" {
			c.page = consentPage
			return
		}
		c.switchOn()
	default:
		a.row = navigate(k, a.row, len(a.rows), step)
	}
}

func (c *Console) toggleRule(rule settings.RuleSwitch) {
	if rule.Locked {
		c.notice = "Limited by .permit.json · change the project file first"
		return
	}
	change := settings.SwitchOff
	if !rule.On {
		change = func(home, cwd string, ids []string) error {
			return settings.SwitchOn(home, cwd, ids, settings.Choice{})
		}
	}
	if err := change(c.home, c.cwd, []string{rule.ID}); err != nil {
		c.notice = err.Error()
		return
	}
	c.reloadScope()
	c.refreshAccess()
}

// Switching on an excluded AWS rule can also widen the saved scope.
func (c *Console) reloadScope() {
	if c.Scope.Profile == "" {
		return
	}
	if s, err := settings.LaunchScope(c.home, c.cwd); err == nil {
		c.Scope, c.catalog = s, s.Reads()
	}
}

func (c *Console) switchOn() {
	a := &c.access
	err := settings.SwitchOn(c.home, c.cwd, []string{a.want.ID}, a.choice)
	var need *settings.GrantChoice
	if errors.As(err, &need) {
		switch {
		case need.Kind == "aws":
			c.accessSetup()
		case len(need.Names) > 0:
			c.pick(need.Kind, need.Names)
		default:
			c.openForm(need.Kind)
		}
		return
	}
	c.openAccess()
	if err != nil {
		c.notice = err.Error()
		return
	}
	c.notice = a.want.Label + " on · applies to running sessions too"
	if risk := broker.CombinedRisk(settings.LoadAccess(c.home, c.cwd), ""); risk != "" {
		c.notice = risk
	}
}

func (c *Console) pick(kind string, names []string) {
	if len(names) == 0 {
		c.openForm(kind)
		return
	}
	c.access.kind = kind
	c.access.names = append(append([]string{}, names...), newGrant)
	c.page, c.scroll = pickPage, 0
}

// The scope is saved next to the switches, wherever those are.
func (c *Console) accessSetup() {
	project, err := settings.ReadProject(c.cwd)
	switch {
	case err == nil:
		if c.Scope.Profile != "" {
			c.notice = settings.ErrProjectSetup.Error()
			return
		}
		c.project = &project
		c.setupForm()
	case errors.Is(err, settings.ErrNoProject):
		c.startSetup()
	default:
		c.notice = err.Error()
		return
	}
	c.access.returning = true
}

// leaveSetup reports whether setup was opened from Permissions.
func (c *Console) leaveSetup() bool {
	if !c.access.returning {
		return false
	}
	c.access.returning = false
	c.saved, c.project = nil, nil
	c.openAccess()
	return true
}

func (c *Console) openForm(kind string) {
	c.access.kind = kind
	c.access.fields = map[string][]formField{
		"kubectl": {{"Namespace", "one namespace, for example shop", ""}, {"Context", "blank uses the current context", ""}},
		"git":     {{"Branches", "allowed for pushes, for example main agent/*", ""}, {"Remote", "", "origin"}},
		"mysql": {{"Instance", "RDS instance, or leave blank", ""}, {"Cluster", "Aurora cluster, or leave blank", ""}, {"Database", "", ""},
			{"DB user", "IAM-enabled read-only user", ""}, {"Tables", "orders=id,status users=id", ""}},
		"redshift": {{"Cluster", "provisioned cluster", ""}, {"Database", "", ""}, {"DB user", "optional", ""},
			{"Views", "reports.orders=country,amount", ""}},
		"cluster": {{"ECS cluster", "the only cluster that proposals may change", ""}},
	}[kind]
	c.page = formPage
	c.focusForm(0)
}

func (c *Console) focusForm(i int) {
	c.field = i
	c.cursor = len(c.access.fields[i].value)
}

func (c *Console) formKey(key tcell.Key, k *tcell.EventKey) {
	fields := c.access.fields
	n := len(fields)
	switch key {
	case tcell.KeyEscape:
		c.openAccess()
	case tcell.KeyTab, tcell.KeyDown:
		c.focusForm((c.field + 1) % n)
	case tcell.KeyBacktab, tcell.KeyUp:
		c.focusForm((c.field + n - 1) % n)
	case tcell.KeyEnter:
		if c.field < n-1 {
			c.focusForm(c.field + 1)
			return
		}
		c.submitForm()
	default:
		fields[c.field].value = c.edit(k, fields[c.field].value, 1024)
	}
}

func (c *Console) submitForm() {
	a := &c.access
	values := make([]string, len(a.fields))
	for i, f := range a.fields {
		values[i] = strings.TrimSpace(f.value)
	}
	if a.kind == "cluster" {
		if !aws.SimpleID.MatchString(values[0]) {
			c.notice = "Enter one ECS cluster name"
			return
		}
		a.choice.Cluster = values[0]
		c.switchOn()
		return
	}
	base, args := grantArgs(a.kind, values)
	name := settings.NewGrantName(c.home, a.kind, base)
	home, cwd, kind := c.home, c.cwd, a.kind
	a.choice.Grant = name
	c.busy = "Checking and saving the grant"
	c.work = func(context.Context) completion {
		err := broker.SaveGrant(kind, home, cwd, name, args, io.Discard)
		if policy.Code(err) == "usage" {
			err = errors.New("Nothing saved · check the values")
		}
		return completion{err: err}
	}
}

// The form uses the same arguments and validation as the save commands.
func grantArgs(kind string, v []string) (base string, args []string) {
	add := func(name, value string) {
		if value != "" {
			args = append(args, "--"+name, value)
		}
	}
	each := func(name, values string) {
		for _, value := range strings.Fields(values) {
			add(name, value)
		}
	}
	switch kind {
	case "kubectl":
		add("namespace", v[0])
		add("context", v[1])
		// The separate switch for logs stays off until it is confirmed.
		return v[0], append(args, "--logs")
	case "git":
		each("branch", v[0])
		add("remote", v[1])
		return "code", args
	case "mysql":
		add("instance", v[0])
		add("cluster", v[1])
		add("database", v[2])
		add("db-user", v[3])
		each("table", v[4])
		return v[2], args
	}
	add("cluster", v[0])
	add("database", v[1])
	add("db-user", v[2])
	each("view", v[3])
	return v[1], args
}

func mark(on bool) string {
	if on {
		return "[x] "
	}
	return "[ ] "
}

func (c *Console) drawAccess(v canvas) (footer string) {
	a := &c.access
	step := v.h - 10
	switch c.page {
	case accessPage:
		v.line(4, v.accent, "What agents may do in this checkout")
		var items []string
		for _, row := range a.rows {
			item := mark(row.On) + row.Label
			if row.Needs != "" {
				item = mark(row.On) + "  " + row.Label
			}
			if row.Problem != "" {
				item += "  · unavailable"
			} else if row.Detail != "" {
				item += "  · " + row.Detail
			}
			items = append(items, item)
		}
		v.menu(5, step, v.w-4, a.row, items)
		if len(a.rows) == 0 {
			return "x reset   Esc back"
		}
		row := a.rows[a.row]
		if row.Problem != "" {
			v.line(v.h-4, v.warn, row.Problem)
		} else if n := len(row.Rules); n > 0 {
			on := 0
			for _, rule := range row.Rules {
				if rule.On {
					on++
				}
			}
			v.line(v.h-4, v.muted, fmt.Sprintf("%d of %d rules on", on, n))
		}
		start := "l launch"
		if c.StartAfter != "" {
			start = "l start " + c.StartAfter
		}
		footer = "Space switch  Enter rules  " + start + "  Esc"
		if v.w >= 80 {
			footer = "Space switch   Enter rules   g grant   s AWS scope   " + start + "   Esc"
		}
	case accessRules:
		row := a.rows[a.row]
		v.line(4, v.accent, row.Label)
		var items []string
		for _, rule := range row.Rules {
			item := mark(rule.On) + rule.ID
			if rule.Locked {
				item = "[-] " + rule.ID + "  · .permit.json"
			}
			items = append(items, item)
		}
		v.menu(5, step, v.w-4, c.scroll, items)
		if !row.On {
			v.line(v.h-4, v.warn, row.Label+" is off as a whole")
		}
		footer = "Space switch   g/G ends   Esc back"
	case consentPage:
		v.line(4, v.warn, "Switch on "+strings.ToLower(a.want.Label[:1])+a.want.Label[1:]+"?")
		y := 6
		for _, line := range wrap(a.want.Warning, v.w-4) {
			v.line(y, v.normal, line)
			y++
		}
		v.line(y+1, v.muted, "Applies to running sessions in this checkout too.")
		footer = "y switch on   Esc cancel"
	case pickPage:
		v.line(4, v.accent, "Choose a saved "+a.kind+" grant")
		v.menu(5, step, v.w-4, c.scroll, a.names)
		footer = "↑↓ select   Enter use   Esc cancel"
	case formPage:
		title := "New " + a.kind + " grant for this checkout"
		if a.kind == "cluster" {
			title = "Which cluster may proposals change?"
		}
		v.line(4, v.accent, title)
		for i, f := range a.fields {
			style := v.muted
			if i == c.field {
				style = v.accent
			}
			v.put(2, 6+i, 14, style, f.label)
			if i == c.field {
				v.input(17, 6+i, f.value, c.cursor)
				v.line(7+len(a.fields), v.muted, f.hint)
			} else {
				v.put(17, 6+i, v.w-19, v.normal, f.value)
			}
		}
		footer = "Tab next   Enter continue   Esc cancel"
	}
	return footer
}

func wrap(text string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		if line != "" && len(line)+1+len(word) > width {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	return append(lines, line)
}
