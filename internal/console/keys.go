package console

import (
	"context"

	"github.com/gdamore/tcell/v2"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
)

func (c *Console) focus(field int) {
	c.field = field
	c.cursor = len(c.draft[field])
}

// All accepted argument and setup values use printable ASCII.
func (c *Console) edit(k *tcell.EventKey, v string, limit int) string {
	at := c.cursor
	switch k.Key() {
	case tcell.KeyCtrlU:
		c.cursor = 0
		return ""
	case tcell.KeyCtrlA, tcell.KeyHome:
		c.cursor = 0
	case tcell.KeyCtrlE, tcell.KeyEnd:
		c.cursor = len(v)
	case tcell.KeyLeft:
		c.cursor = max(0, at-1)
	case tcell.KeyRight:
		c.cursor = min(len(v), at+1)
	case tcell.KeyDelete:
		if at < len(v) {
			return v[:at] + v[at+1:]
		}
	case tcell.KeyBackspace, tcell.KeyBackspace2:
		if at > 0 {
			c.cursor--
			return v[:at-1] + v[at:]
		}
	case tcell.KeyRune:
		if r := k.Rune(); r >= 32 && r < 127 && len(v) < limit {
			c.cursor++
			return v[:at] + string(r) + v[at:]
		}
	}
	return v
}

func navigate(k *tcell.EventKey, pos, n, step int) int {
	switch k.Key() {
	case tcell.KeyUp:
		pos--
	case tcell.KeyDown:
		pos++
	case tcell.KeyPgUp:
		pos -= step
	case tcell.KeyPgDn:
		pos += step
	case tcell.KeyHome:
		pos = 0
	case tcell.KeyEnd:
		pos = n - 1
	case tcell.KeyRune:
		switch k.Rune() {
		case 'j':
			pos++
		case 'k':
			pos--
		case 'g':
			pos = 0
		case 'G':
			pos = n - 1
		}
	}
	return max(0, min(pos, n-1))
}

func (c *Console) key(k *tcell.EventKey, h int) {
	key, r := k.Key(), k.Rune()
	if key != tcell.KeyRune {
		r = 0
	}
	if key == tcell.KeyCtrlC {
		c.quit = true
		return
	}
	c.notice = ""
	if c.mode != "" {
		switch key {
		case tcell.KeyEscape:
			c.mode = ""
		case tcell.KeyEnter:
			if c.mode == "/" {
				c.mode = ""
			} else {
				c.read(c.text)
			}
		default:
			c.text = c.edit(k, c.text, 2048)
			if c.mode == "/" {
				c.filter = c.text
				c.pos = 0
			}
		}
		return
	}
	if c.accessKey(k, h) {
		return
	}
	if c.page == setupPage {
		fields := 4
		if c.project != nil {
			fields = 3
		}
		switch key {
		case tcell.KeyEscape:
			if c.Scope.Profile == "" && c.project == nil {
				c.saved = settings.SavedScopes(c.home)
				if len(c.saved) > 0 {
					c.page, c.pos = reuse, 0
					return
				}
			}
			if c.leaveSetup() {
				return
			}
			if c.setupOnly || c.Scope.Profile == "" {
				c.quit = true
			} else {
				c.page = browse
			}
		case tcell.KeyCtrlR:
			if c.project != nil {
				return
			}
			switch c.proposed().PresetName() {
			case aws.Diagnostics:
				c.draftPreset = aws.Metadata
			case aws.Metadata:
				c.draftPreset = aws.AllReads
			default:
				c.draftPreset = aws.Diagnostics
			}
		case tcell.KeyCtrlP:
			if len(c.choices) > 0 {
				c.showProfiles()
				return
			}
			fallthrough
		case tcell.KeyCtrlL:
			home := c.home
			c.busy = "Listing local AWS profiles"
			c.work = func(ctx context.Context) completion {
				names, err := broker.Profiles(ctx, home)
				return completion{names: names, err: err}
			}
		case tcell.KeyTab, tcell.KeyDown, tcell.KeyBacktab, tcell.KeyUp, tcell.KeyEnter:
			if c.field == 0 && c.draft[0] != c.draftProfile {
				c.selectProfile(c.draft[0])
				return
			}
			if key == tcell.KeyTab || key == tcell.KeyDown {
				c.focus((c.field + 1) % fields)
				return
			}
			if key == tcell.KeyBacktab || key == tcell.KeyUp {
				c.focus((c.field + fields - 1) % fields)
				return
			}
			if c.field < fields-1 {
				c.focus(c.field + 1)
				return
			}
			if c.proposed().ValidateLocal() != nil {
				c.notice = "Check profile, 12-digit account, region and optional ECS name"
				return
			}
			c.page = review
		default:
			c.draft[c.field] = c.edit(k, c.draft[c.field], 255)
		}
		return
	}
	if key == tcell.KeyEscape || r == 'q' {
		switch c.page {
		case reuse:
			c.quit = !c.leaveSetup()
		case browse:
			if r == 'q' {
				c.quit = true
			} else if c.filter != "" {
				c.filter = ""
				c.pos = 0
			}
		case review, confirm, chooseProfile:
			if len(c.saved) > 0 {
				c.page = reuse
				return
			}
			c.page = setupPage
			c.pos = 0
		case helpPage, permissions:
			c.page = c.back
			c.lines = nil
			c.offset, c.scroll = 0, 0
		case savedActivity:
			c.page = history
			c.scroll, c.offset = 0, 0
			c.lines = nil
		default:
			c.page = c.base()
			c.lines = nil
			c.scroll = 0
		}
		return
	}
	if r == 'r' && (c.page == review || c.page == confirm || c.page == reuse || c.page == browse) {
		c.showRules()
		return
	}
	step := max(1, h-10)
	switch c.page {
	case chooseProfile:
		c.pos = navigate(k, c.pos, len(c.choices), step)
		if key == tcell.KeyEnter {
			c.selectProfile(c.choices[c.pos])
		}
	case reuse:
		switch r {
		case 'n':
			c.setupForm()
		case 'y':
			c.verify(c.saved[c.pos])
		default:
			c.pos = navigate(k, c.pos, len(c.saved), step)
		}
	case review:
		if r == 'y' {
			c.verify(c.proposed())
		}
	case confirm:
		if r == 'y' {
			draft := c.proposed()
			draft.RoleID = c.role.ID
			c.saveScope(draft)
		}
	case result, savedActivity, permissions:
		if c.page == savedActivity && (r == 'r' || r == 't') {
			if r == 't' {
				c.timeline = !c.timeline
			}
			c.loadSessions()
		}
		if key == tcell.KeyLeft || r == 'h' {
			c.offset = max(0, c.offset-20)
		}
		if key == tcell.KeyRight || r == 'l' {
			c.offset = min(max(0, c.maxWidth-1), c.offset+20)
		}
		c.scroll = navigate(k, c.scroll, max(1, len(c.lines)-step+1), step)
	case history:
		if r == 'h' {
			c.loadSessions()
		}
		c.scroll = navigate(k, c.scroll, max(1, len(c.events)-step+1), step)
	case launch:
		c.scroll = navigate(k, c.scroll, len(policy.Launchers), 1)
		if key == tcell.KeyEnter {
			c.agent = policy.Launchers[c.scroll]
		}
	case browse:
		keys := c.reads()
		c.pos = navigate(k, c.pos, len(keys), step)
		switch r {
		case '/':
			c.mode = "/"
			c.text = c.filter
			c.cursor = len(c.text)
		case ':':
			c.mode = ":"
			c.text = "aws "
			c.cursor = len(c.text)
		case 's':
			if _, review, err := settings.ReviewCheckout(c.home, c.cwd); err == nil && review.Project {
				c.notice = settings.ErrProjectSetup.Error()
				return
			}
			c.startSetup()
		case 'a':
			c.page = history
			c.scroll = 0
		case 'p':
			c.openAccess()
		case 'l':
			c.page = launch
			c.scroll = 0
		case '?':
			c.back = c.page
			c.page = helpPage
		}
		if key == tcell.KeyEnter && len(keys) > 0 {
			c.mode = ":"
			c.text = c.example(keys[c.pos])
			c.cursor = len(c.text)
		}
	}
}
