package console

import (
	"errors"
	"fmt"
	"strings"

	"github.com/gdamore/tcell/v2"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/settings"
)

// accessState belongs to the Permissions pages. Every change is saved right
// away, so there is no draft that could differ from what agents may do.
type accessState struct {
	rows    []settings.Switch
	row     int
	want    settings.Capability // being switched on
	cluster string              // the target for ECS proposals
	// returning is set while the AWS setup was opened from here.
	returning bool
}

// NewPermissions opens the console where access is chosen. It also works
// without an AWS scope.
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
	case clusterPage:
		switch key {
		case tcell.KeyEscape:
			c.openAccess()
		case tcell.KeyEnter:
			if a.cluster = strings.TrimSpace(a.cluster); !aws.SimpleID.MatchString(a.cluster) {
				c.notice = "Enter one ECS cluster name"
				return true
			}
			c.switchOn()
		default:
			a.cluster = c.edit(k, a.cluster, 255)
		}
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
		c.accessSetup()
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
		a.want, a.cluster = row.Capability, ""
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
			return settings.SwitchOn(home, cwd, ids, "")
		}
	}
	if err := change(c.home, c.cwd, []string{rule.ID}); err != nil {
		c.notice = err.Error()
		return
	}
	c.reloadScope()
	c.refreshAccess()
	// A single read leaves the list once it is no longer excluded.
	c.scroll = max(0, min(c.scroll, len(c.access.rows[c.access.row].Rules)-1))
}

// Switching on an excluded read can also change the saved scope.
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
	err := settings.SwitchOn(c.home, c.cwd, []string{a.want.ID}, a.cluster)
	switch {
	case errors.Is(err, settings.ErrNoSettings):
		c.accessSetup()
		return
	case errors.Is(err, settings.ErrNoCluster):
		c.page, c.cursor = clusterPage, 0
		return
	}
	c.openAccess()
	if err != nil {
		c.notice = err.Error()
		return
	}
	c.notice = a.want.Label + " on · applies to running sessions too"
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
			footer = "Space switch   Enter rules   s AWS scope   " + start + "   Esc"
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
	case clusterPage:
		v.line(4, v.accent, "Which cluster may proposals change?")
		v.put(2, 6, 14, v.accent, "ECS cluster")
		v.input(17, 6, a.cluster, c.cursor)
		footer = "Enter continue   Esc cancel"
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
