package console

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"unicode"

	"github.com/gdamore/tcell/v2"
	"github.com/mattn/go-runewidth"

	"github.com/glutamate-dev/permit/internal/aws"
)

type canvas struct {
	tcell.Screen
	w, h                                int
	accent, muted, active, warn, normal tcell.Style
}

func surface(screen tcell.Screen) canvas {
	w, h := screen.Size()
	plain := tcell.StyleDefault
	v := canvas{screen, w, h, plain.Bold(true), plain, plain.Reverse(true), plain.Bold(true), plain}
	if os.Getenv("NO_COLOR") == "" && screen.Colors() > 0 {
		v.accent = v.accent.Foreground(tcell.ColorLightSeaGreen)
		v.muted = plain.Foreground(tcell.ColorSlateGray)
		v.active = plain.Background(tcell.ColorLightSeaGreen).Foreground(tcell.ColorBlack).Bold(true)
		v.warn = v.warn.Foreground(tcell.ColorOrange)
	}
	return v
}

func (v canvas) put(x, y, width int, style tcell.Style, text string) {
	end := min(v.w, x+width)
	if y < 0 || y >= v.h || x >= end {
		return
	}
	for _, r := range text {
		if !unicode.IsPrint(r) {
			r = '?'
		}
		size := runewidth.RuneWidth(r)
		if size <= 0 {
			continue
		}
		if x+size > end {
			return
		}
		v.SetContent(x, y, r, nil, style)
		x += size
	}
}

func (v canvas) line(y int, style tcell.Style, text string) {
	v.put(2, y, v.w-4, style, text)
}

func (v canvas) input(x, y int, value string, cursor int) {
	width := v.w - x - 2
	start := max(0, cursor-width+1)
	v.put(x, y, width, v.accent, value[start:])
	v.ShowCursor(x+cursor-start, y)
}

func (v canvas) menu(y, count, width, pos int, items []string) {
	first := max(0, min(pos-count/2, len(items)-count))
	for i := first; i < min(len(items), first+count); i++ {
		label := "  " + items[i]
		style := v.normal
		if i == pos {
			label = "› " + items[i] + strings.Repeat(" ", width)
			style = v.active
		}
		v.put(2, y+i-first, width, style, label)
	}
}

func displayDirectory(path string, width int) string {
	// TruncateLeft takes the number of cells to remove, not the target width.
	if extra := runewidth.StringWidth(path) - width; extra > 0 {
		return runewidth.TruncateLeft(path, extra+1, "…")
	}
	return path
}

// Keep the full identifiers and permission summary in view whenever y
// would verify or save a scope. Account, profile and role IDs are ASCII.
func (c *Console) reviewWidth() int {
	var d aws.Scope
	switch c.page {
	case reuse:
		d = c.saved[c.pos]
	case review, confirm:
		d = c.proposed()
	default:
		return 0
	}
	account := d.Account + " · " + d.Region
	width := max(runewidth.StringWidth(d.Summary()), len("ECS  ")+len(aws.ClusterLabel(d.Cluster)))
	switch c.page {
	case reuse:
		width = max(width, len("Profile  ")+len(d.Profile), len("Role  ")+len(d.RoleID))
	case review:
		width = max(width, len(d.Profile))
	case confirm:
		account = "Account matched · " + account
		width = max(width, len(d.Profile), len("Role  ")+runewidth.StringWidth(c.role.Name), len("Pin   ")+len(c.role.ID))
	}
	return 4 + max(width, runewidth.StringWidth(account))
}

func (c *Console) draw(screen tcell.Screen) {
	v := surface(screen)
	v.Clear()
	v.HideCursor()
	defer v.Show()
	if v.w < 52 || v.h < 16 {
		v.put(0, 0, v.w, v.warn, "Resize to 52 × 16 · Ctrl-C quits")
		return
	}
	v.put(2, 1, 10, v.active, "  PERMIT  ")
	accessView := slices.Contains([]string{accessPage, accessRules, consentPage, pickPage, formPage}, c.page)
	if accessView || c.page == launch {
		v.put(14, 1, v.w-30, v.accent, c.page)
	} else {
		v.put(14, 1, v.w-30, v.accent, "AWS  /  "+c.page)
	}
	if accessView {
	} else if c.Scope.Profile == "" {
		v.put(v.w-7, 1, 5, v.accent, "SETUP")
	} else {
		v.put(v.w-13, 1, 11, v.warn, "LIVE · READ")
	}
	s := c.Scope
	if accessView {
		v.line(2, v.normal, displayDirectory(c.cwd, v.w-4))
	} else if c.project != nil {
		v.line(2, v.warn, ".permit.json · review shared AWS rules")
	} else if c.page == savedActivity {
		v.line(2, v.normal, "All checkouts · broker requests · UTC")
	} else if s.Profile != "" {
		v.line(2, v.normal, fmt.Sprintf("…%s  %s  ECS %s  ·  %s  ·  %s", s.Account[8:], s.Region, aws.ClusterLabel(s.Cluster), s.Profile, s.PinLabel()))
	} else {
		v.line(2, v.muted, "No saved scope for this directory")
	}
	v.line(3, v.muted, strings.Repeat("─", v.w-4))
	footer := "Esc back"
	step := v.h - 10
	switch c.page {
	case accessPage, accessRules, consentPage, pickPage, formPage:
		footer = c.drawAccess(v)
	case reuse:
		d := c.saved[c.pos]
		if len(c.saved) == 1 {
			v.line(4, v.accent, "Use this scope for the directory below?")
		} else {
			v.line(4, v.accent, fmt.Sprintf("Saved scope %d of %d · ↑↓ choose", c.pos+1, len(c.saved)))
		}
		v.line(5, v.normal, displayDirectory(c.cwd, v.w-4))
		v.line(6, v.normal, "Profile  "+d.Profile)
		v.line(7, v.normal, d.Account+" · "+d.Region)
		v.line(8, v.normal, "ECS  "+aws.ClusterLabel(d.Cluster))
		if d.RoleID != "" {
			v.line(9, v.normal, "Role  "+d.RoleID)
			footer = "y verify & save   n new scope   Esc cancel"
			if c.StartAfter != "" && !c.access.returning {
				footer = "y verify, save & run " + c.StartAfter + "   n new   Esc quit"
			}
		} else {
			v.line(9, v.warn, "Account only · review identity before saving")
			footer = "y verify with STS   n new scope   Esc cancel"
		}
		v.line(10, v.warn, d.Summary())
		v.line(11, v.muted, "r review rules · STS checks identity only")
	case setupPage:
		v.line(4, v.accent, "Use a dedicated read-only profile")
		for i, name := range []string{"Profile", "Account ID", "Region", "ECS cluster"} {
			if i == 3 && c.project != nil {
				v.line(9, v.normal, "ECS cluster    "+aws.ClusterLabel(c.project.Cluster))
				continue
			}
			style := v.muted
			if c.field == i {
				style = v.accent
			}
			v.put(2, 6+i, 14, style, name)
			if c.field == i {
				v.input(17, 6+i, c.draft[i], c.cursor)
			} else {
				v.put(17, 6+i, v.w-19, v.normal, c.draft[i])
			}
		}
		if c.project != nil {
			v.line(11, v.warn, c.proposed().Summary())
			v.line(12, v.muted, "Project limits apply within your approval")
		} else {
			v.line(11, v.muted, "ECS  blank = all · name = pin · - = list only")
			v.line(12, v.muted, "Ctrl-R preset · "+c.proposed().PresetName())
		}
		if v.h >= 19 {
			v.line(13, v.muted, "Ctrl-L adds CLI profiles · Ctrl-U clears")
		}
		footer = "^P profiles   Tab next   Enter continue   Esc"
	case chooseProfile:
		v.line(4, v.accent, "Choose a profile · region · account")
		v.menu(5, step, v.w-4, c.pos, c.profileChoices())
		footer = "↑↓ select   Enter use   Esc manual entry"
	case review:
		d := c.proposed()
		v.line(4, v.warn, "Verify this scope with STS?")
		v.line(5, v.normal, displayDirectory(c.cwd, v.w-4))
		v.line(6, v.normal, d.Profile)
		v.line(7, v.normal, d.Account+" · "+d.Region)
		v.line(8, v.normal, "ECS "+aws.ClusterLabel(d.Cluster))
		v.line(10, v.warn, d.Summary())
		v.line(11, v.normal, "STS checks identity. Review IAM separately.")
		if v.h > 17 {
			v.line(12, v.muted, "Review the identity before saving.")
		}
		footer = "y verify account   r rules   Esc edit"
	case confirm:
		d := c.proposed()
		v.line(4, v.accent, "Account matched · "+d.Account+" · "+d.Region)
		v.line(5, v.normal, d.Profile)
		v.line(6, v.normal, "ECS  "+aws.ClusterLabel(d.Cluster))
		if c.role.ID != "" {
			v.line(7, v.normal, "Role  "+c.role.Name)
			v.line(8, v.normal, "Pin   "+c.role.ID)
		} else {
			v.line(7, v.warn, "No assumed role · account check only")
		}
		v.line(9, v.warn, d.Summary())
		v.line(10, v.warn, "r rules · IAM permissions unverified")
		if c.project != nil {
			v.line(11, v.warn, "Bind project rules up to this scope?")
		} else if c.Scope.Profile == "" {
			v.line(11, v.normal, "Save settings for this directory?")
		} else {
			v.line(11, v.normal, "Replace settings for this directory?")
		}
		v.line(12, v.muted, displayDirectory(c.cwd, v.w-4))
		footer = "y save scope    Esc edit"
		if len(c.saved) > 0 {
			footer = "y save scope    Esc back"
		}
		if c.StartAfter != "" && !c.access.returning {
			footer = "y save & run " + c.StartAfter + "    Esc back"
		}
	case browse:
		keys := c.reads()
		label := fmt.Sprintf("OPERATIONS   %d/%d", min(c.pos+1, len(keys)), len(keys))
		if c.filter != "" {
			label += "    /" + c.filter
		}
		v.line(4, v.muted, label)
		if len(keys) == 0 {
			v.line(6, v.warn, "No matching read · Esc clears the filter")
		} else {
			key := keys[c.pos]
			width := v.w - 4
			if v.w >= 78 {
				width = min(50, v.w/2)
			}
			v.menu(5, step, width, c.pos, keys)
			if v.w >= 78 {
				left := width + 5
				op := c.catalog[key]
				fields := op.Fields
				v.put(left, 5, v.w-left-2, v.accent, op.IAM)
				v.put(left, 7, v.w-left-2, v.muted, "RETURNED FIELDS")
				for i, f := range fields {
					if i >= step-3 {
						break
					}
					if i == step-4 && len(fields) > step-3 {
						f = fmt.Sprintf("+ %d more", len(fields)-i)
					}
					v.put(left, 8+i, v.w-left-2, v.normal, runewidth.TruncateLeft(f, v.w-left-2, "…"))
				}
			}
			v.line(v.h-5, v.accent, "aws "+aws.Syntax(key, c.catalog[key]))
			if c.mode == "" && c.notice == "" {
				hint := "Filtered JSON · first page by default"
				if c.catalog[key].HasOption("max-items") {
					hint += " · --max-items 1–1000"
				} else if key == aws.SummaryKey || key == "ecs list-services" {
					hint = "Filtered JSON · up to 100 services"
				}
				v.line(v.h-4, v.muted, hint)
			}
		}
		footer = "/ find  : aws  ↵ edit  l launch  p access  ?  q"
		if v.w >= 80 {
			footer = "↑↓ move  / find  : aws  Enter edit  l launch  p permissions  a log  s setup  ?  q"
		}
	case result, history, savedActivity, permissions:
		n := len(c.lines)
		if c.page == history {
			n = len(c.events)
		}
		label := fmt.Sprintf("%s   %d–%d / %d", c.title, min(c.scroll+1, n), min(c.scroll+step, n), n)
		if c.page == history {
			label = fmt.Sprintf("UTC   ·   %d recent events   ·   in memory", n)
		}
		v.line(4, v.accent, label)
		if n == 0 {
			v.line(6, v.muted, "Run a read or launch an agent to see activity.")
		}
		for i := c.scroll; i < min(n, c.scroll+step); i++ {
			var line string
			if c.page == history {
				line = c.events[n-1-i]
			} else {
				line = c.lines[i]
				if c.offset > 0 {
					runes := []rune(line)
					line = string(runes[min(len(runes), c.offset):])
				}
			}
			style := v.normal
			if strings.Contains(line, "denied") || strings.Contains(line, "failed") || strings.Contains(line, "blocked (") || strings.Contains(line, "unconfirmed") {
				style = v.warn
			}
			v.line(5+i-c.scroll, style, line)
		}
		if c.page == result {
			v.line(v.h-5, v.muted, "Selected fields · results may be incomplete")
		}
		footer = "↑↓ scroll   h saved sessions   Esc back"
		if c.page == result || c.page == permissions {
			footer = "↑↓ scroll   ←→ pan   g/G ends   Esc back"
		} else if c.page == savedActivity {
			footer = "↑↓ scroll  ←→ pan  t events  r refresh  Esc"
			if c.timeline {
				footer = "↑↓ scroll  ←→ pan  t summary  r refresh  Esc"
			}
		}
	case launch:
		v.line(4, v.accent, "Start a session in this directory")
		v.menu(5, 3, v.w-4, c.scroll, []string{"Codex", "Claude Code", "Zsh  ·  try aws help"})
		v.line(9, v.warn, "Only broker requests are checked.")
		v.line(10, v.normal, "Agents can share results with model providers.")
		v.line(11, v.normal, "Exit to return here and review activity.")
		if v.h >= 18 {
			network := []string{"Shell network disabled", "Network enabled", "Network disabled"}[c.scroll]
			v.line(12, v.muted, network+" · uses the saved Permissions")
		}
		footer = "↑↓ select   Enter launch   Esc cancel"
	case helpPage:
		for i, line := range []string{
			"j/k  move      g/G  first / last",
			"/    filter reads     Esc clears",
			":    type an aws command (no shell)",
			"↵    edit, then Enter to run · ^U clear",
			"p    permissions for agents here    l  launch",
			"a    activity, then h for saved sessions",
			"r    rules     s  change scope     q  quit",
			"Only broker requests are checked.",
		} {
			v.line(4+i, v.normal, line)
		}
	}
	if w := c.reviewWidth(); w > v.w {
		v.line(12, v.warn, fmt.Sprintf("Resize to %d columns to review and verify", w))
		footer = "r rules   Esc back"
		if c.page == reuse {
			footer = "↑↓ choose   r rules   n new   Esc cancel"
		}
	}
	if c.mode != "" {
		v.line(v.h-4, v.normal, c.mode)
		v.input(4, v.h-4, c.text, c.cursor)
		footer = "Enter run   Ctrl-U clear   Esc cancel"
		if c.mode == "/" {
			footer = "Enter select   Esc close"
		}
	}
	if c.notice != "" {
		v.line(v.h-3, v.warn, c.notice)
	}
	if c.busy != "" {
		v.HideCursor()
		footer = c.busy + " …   Esc cancel"
	}
	v.line(v.h-2, v.accent, footer)
}
