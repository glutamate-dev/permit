package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/gdamore/tcell/v2"
)

const (
	welcome       = "Welcome"
	reuse         = "Reuse scope"
	browse        = "Reads"
	setupPage     = "Setup"
	chooseProfile = "Profiles"
	review        = "Review scope"
	confirm       = "Confirm identity"
	result        = "Response"
	history       = "Activity"
	savedActivity = "Sessions"
	launch        = "Launch"
	helpPage      = "Keys"
)

var launchers = []string{"codex", "claude", "sh"}

// State belongs to the event loop. Workers only receive copies of the request.
type console struct {
	home, cwd                      string
	scope                          scope
	offline, setupOnly             bool
	page, back, mode, text, notice string
	draft                          [4]string
	role                           verifiedRole
	field, pos, scroll             int
	filter                         string
	choices, lines, events         []string
	hints                          map[string]profileHint
	draftProfile                   string
	saved                          []scope
	startAfter                     string
	catalog                        map[string]operation
	offset, cursor                 int
	maxWidth                       int
	title, agent                   string
	quit                           bool
	work                           func(context.Context) completion
	busy                           string
	journal                        *journal
	timeline                       bool
}

type completion struct {
	role  verifiedRole
	err   error
	data  []byte
	names []string
}

func newConsole(home, cwd string, s scope, offline, setupOnly bool) *console {
	c := &console{home: home, cwd: cwd, scope: s, offline: offline, setupOnly: setupOnly, page: browse}
	if offline {
		c.scope = demoScope
	}
	if c.scope.Profile == "" {
		c.page = welcome
	}
	if setupOnly {
		c.startSetup()
	}
	c.catalog = availableReads(c.scope.Cluster, c.offline)
	return c
}

func (c *console) startSetup() {
	if c.scope.Profile == "" {
		c.saved = savedScopes(c.home)
		if len(c.saved) > 0 {
			c.page, c.pos = reuse, 0
			return
		}
	}
	c.setupForm()
}

func (c *console) setupForm() {
	c.saved = nil
	c.pos = 0
	s := c.scope
	c.draft = [4]string{s.Profile, s.Account, s.Region, s.Cluster}
	if s.Profile != "" {
		c.draft[3] = clusterInput(s.Cluster)
	}
	c.draftProfile = s.Profile
	c.focus(0)
	c.page = setupPage
	c.hints = map[string]profileHint{}
	c.choices = nil
	hints, err := scanAWSConfig(c.home)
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

func (c *console) showProfiles() {
	c.page = chooseProfile
	c.pos = max(0, slices.Index(c.choices, c.draft[0]))
}

func (c *console) selectProfile(name string) {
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
		if c.draft[2] != "" {
			c.focus(3)
		}
	}
	if hint.Name != "" {
		c.notice = "From ~/.aws/config · verify account and region"
	}
}

func (c *console) profileChoices() []string {
	labels := make([]string, 0, len(c.choices))
	for _, name := range c.choices {
		hint := c.hints[name]
		label := name
		if hint.Region != "" {
			label += "  ·  " + hint.Region
		}
		if hint.Account != "" {
			label += "  ·  " + hint.masked()
		}
		labels = append(labels, label)
	}
	return labels
}

func (c *console) proposed() scope {
	return scope{Profile: c.draft[0], Account: c.draft[1], Region: c.draft[2], Cluster: localCluster(c.draft[3])}
}

func (c *console) reads() []string {
	var keys []string
	terms := strings.Fields(strings.ToLower(c.filter))
next:
	for key := range c.catalog {
		for _, term := range terms {
			if !strings.Contains(key, term) {
				continue next
			}
		}
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func (c *console) example(key string) string {
	op := c.catalog[key]
	parts := []string{"aws", key}
	for _, spec := range strings.Fields(op.options) {
		if spec == "cluster?" {
			spec = "cluster"
		}
		if strings.HasSuffix(spec, "?") {
			continue
		}
		value := ""
		if spec == "cluster" || spec == "clusters" {
			value = c.scope.Cluster
			if value == "*" {
				value = "default"
			}
		}
		if spec == "services" && c.offline {
			value = "api"
		}
		parts = append(parts, "--"+spec, value)
		if value == "" {
			break
		}
	}
	return strings.Join(parts, " ")
}

func (c *console) read(line string) {
	args := strings.Fields(line)
	if len(args) > 0 && args[0] == "aws" {
		args = args[1:]
	}
	if !c.offline && c.journal == nil {
		j, err := startJournal(c.home, c.cwd, "console", c.scope, false)
		if err != nil {
			c.notice = err.Error()
			return
		}
		c.journal = j
	}
	if _, err := c.scope.command(args); err != nil {
		if writeErr := c.journal.decision(args, err); writeErr != nil {
			c.notice = writeErr.Error()
			return
		}
		c.notice = strings.TrimPrefix(err.Error(), "Permit ")
		if requestCode(err) == "usage" {
			c.record("invalid", actionName(args))
		} else {
			c.notice = "Denied · " + strings.TrimPrefix(c.notice, "denied ")
			c.record("denied", actionName(args))
		}
		return
	}
	c.title = actionName(args)
	c.mode = ""
	home, s, demo, j := c.home, c.scope, c.offline, c.journal
	c.busy = "Reading " + c.title
	c.work = func(ctx context.Context) completion {
		data, err := inspect(ctx, home, s, demo, args, j)
		return completion{data: data, err: err}
	}
}

func (c *console) record(status, key string) {
	c.addEvent(fmt.Sprintf("%s   %-9s %s", time.Now().UTC().Format("15:04:05"), status, key))
}

func (c *console) addEvent(event string) {
	c.events = append(c.events, event)
	if len(c.events) > 200 {
		c.events = c.events[1:]
	}
}

// The broker emits only catalog names, timestamps and outcomes.
func (c *console) Write(p []byte) (int, error) {
	c.addEvent(strings.TrimSpace(string(p)))
	return len(p), nil
}

func (c *console) loadSessions() {
	home, offline, timeline := c.home, c.offline, c.timeline
	c.busy = "Loading recent sessions"
	c.work = func(ctx context.Context) completion {
		if home == "" {
			var err error
			home, _, err = localPaths()
			if err != nil {
				return completion{err: err}
			}
		}
		report, err := readActivity(home, time.Now().Add(-24*time.Hour), offline, timeline)
		return completion{data: []byte(report.text()), err: err}
	}
}

func (c *console) showLines(page, text string) {
	c.lines = strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	c.maxWidth = 0
	for _, line := range c.lines {
		c.maxWidth = max(c.maxWidth, len([]rune(line)))
	}
	c.scroll, c.offset = 0, 0
	c.page = page
}

func (c *console) finish(r completion) {
	c.busy = ""
	c.work = nil
	if r.err != nil {
		c.notice = r.err.Error()
		if c.page == browse {
			c.record("failed", c.title)
		}
		return
	}
	switch c.page {
	case history, savedActivity:
		c.title = "Last 24h"
		if c.timeline {
			c.title = "Events · UTC"
		}
		c.showLines(savedActivity, string(r.data))
	case setupPage:
		c.choices = r.names
		for name := range c.hints {
			c.choices = append(c.choices, name)
		}
		slices.Sort(c.choices)
		c.choices = slices.Compact(c.choices)
		c.showProfiles()
	case reuse:
		s := c.saved[c.pos]
		if s.RoleID != "" {
			if r.role.id != s.RoleID {
				c.notice = "Role mismatch · nothing saved"
				return
			}
			c.saveScope(s)
			return
		}
		// Account-only settings need explicit review of the current identity.
		c.draft = [4]string{s.Profile, s.Account, s.Region, clusterInput(s.Cluster)}
		fallthrough
	case review:
		c.role = r.role
		c.page = confirm
	case browse:
		var out bytes.Buffer
		if json.Indent(&out, r.data, "", "  ") != nil {
			c.notice = "Invalid broker response"
			return
		}
		c.record("ok", c.title)
		c.showLines(result, out.String())
		truncated := bytes.Contains(r.data, []byte(`"_permitTruncated":true`))
		omitted := bytes.Contains(r.data, []byte(`"_permitOmitted":[`))
		switch {
		case truncated && omitted:
			c.notice = "Partial result · values withheld, see JSON"
		case truncated:
			c.notice = "Partial result · AWS returned a continuation marker"
		case omitted:
			c.notice = "Values withheld by filtering, see JSON"
		}
	}
}

func (c *console) focus(field int) {
	c.field = field
	c.cursor = len(c.draft[field])
}

// All accepted argument and setup values use printable ASCII.
func (c *console) edit(k *tcell.EventKey, v string, limit int) string {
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

func (c *console) key(k *tcell.EventKey, h int) {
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
	if c.page == setupPage {
		switch key {
		case tcell.KeyEscape:
			if c.setupOnly {
				c.quit = true
			} else if c.scope.Profile == "" {
				c.page = welcome
			} else {
				c.page = browse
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
				names, err := profiles(ctx, home)
				return completion{names: names, err: err}
			}
		case tcell.KeyTab, tcell.KeyDown, tcell.KeyBacktab, tcell.KeyUp, tcell.KeyEnter:
			if c.field == 0 && c.draft[0] != c.draftProfile {
				c.selectProfile(c.draft[0])
				return
			}
			if key == tcell.KeyTab || key == tcell.KeyDown {
				c.focus((c.field + 1) % 4)
				return
			}
			if key == tcell.KeyBacktab || key == tcell.KeyUp {
				c.focus((c.field + 3) % 4)
				return
			}
			if c.field < 3 {
				c.focus(c.field + 1)
				return
			}
			if c.proposed().validateLocal() != nil {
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
		case welcome:
			c.quit = true
		case browse:
			if r == 'q' {
				c.quit = true
			} else if c.filter != "" {
				c.filter = ""
				c.pos = 0
			}
		case reuse:
			if c.setupOnly {
				c.quit = true
			} else {
				c.page = welcome
			}
		case review, confirm, chooseProfile:
			if len(c.saved) > 0 {
				c.page = reuse
				return
			}
			c.page = setupPage
			c.pos = 0
		case helpPage:
			c.page = c.back
		case savedActivity:
			c.page = history
			c.scroll, c.offset = 0, 0
			c.lines = nil
		default:
			c.page = browse
			c.lines = nil
			c.scroll = 0
		}
		return
	}
	step := max(1, h-10)
	switch c.page {
	case welcome:
		if r == 's' || key == tcell.KeyEnter {
			c.startSetup()
		}
		if r == 'd' {
			c.offline = true
			c.scope = demoScope
			c.catalog = availableReads(c.scope.Cluster, true)
			c.page = browse
		}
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
			draft.RoleID = c.role.id
			c.saveScope(draft)
		}
	case result, savedActivity:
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
		c.scroll = navigate(k, c.scroll, len(launchers), 1)
		if key == tcell.KeyEnter {
			c.agent = launchers[c.scroll]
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
			if c.offline {
				c.notice = "Demo only · exit and run permit setup to configure live AWS"
			} else {
				c.startSetup()
			}
		case 'a':
			c.page = history
			c.scroll = 0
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

func (c *console) verify(s scope) {
	home := c.home
	c.busy = "Verifying account with STS"
	c.work = func(ctx context.Context) completion {
		b, err := openBroker(ctx, home, s, false)
		if err != nil {
			return completion{err: err}
		}
		role, err := b.verifyIdentity()
		return completion{role: role, err: err}
	}
}

func (c *console) saveScope(draft scope) {
	if err := c.journal.close(false); err != nil {
		c.notice = err.Error()
		c.journal = nil
		return
	}
	c.journal = nil
	s, err := checkoutSettings(c.home, c.cwd, &draft, c.scope.Profile == "")
	if errors.Is(err, os.ErrExist) {
		c.notice = "Settings changed · reopen to review"
		return
	}
	if err != nil {
		c.notice = err.Error()
		return
	}
	c.saved = nil
	c.scope = s
	c.catalog = availableReads(s.Cluster, false)
	c.page = browse
	c.filter = ""
	c.pos = 0
	c.events = nil
	c.notice = "Account matched · saved for this checkout"
	c.quit = c.setupOnly
}

func (c *console) launchAgent(screen tcell.Screen) error {
	agent := c.agent
	c.agent = ""
	args := []string{"--demo"}
	if !c.offline {
		// Launch exactly the displayed scope even if another terminal edits settings.
		s := c.scope
		args = []string{"--profile", s.Profile, "--account", s.Account, "--region", s.Region, "--cluster", clusterInput(s.Cluster), "--role-id", s.RoleID}
	}
	if err := screen.Suspend(); err != nil {
		return err
	}
	c.record("start", agent)
	err := launchLocal(append(args, agent), c)
	if resumeErr := screen.Resume(); resumeErr != nil {
		return resumeErr
	}
	c.record("exit", agent)
	c.page = history
	c.scroll = 0
	if err != nil {
		c.notice = err.Error()
	}
	return nil
}

func (c *console) run() (runErr error) {
	screen, err := tcell.NewScreen()
	if err != nil {
		return err
	}
	if err = screen.Init(); err != nil {
		return err
	}
	screen.EnablePaste()
	pasting := false
	defer func() {
		screen.Fini()
		if c.setupOnly && c.startAfter == "" && c.notice != "" && c.page == browse {
			fmt.Fprintln(os.Stdout, c.notice+" · run permit to open the console")
			fmt.Fprintln(os.Stdout, "Use your usual codex and claude commands · review permit shell-init --local")
		}
	}()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	events := make(chan tcell.Event)
	go screen.ChannelEvents(events, ctx.Done())
	done := make(chan completion, 1)
	var cancel context.CancelFunc
	defer func() {
		if cancel != nil {
			cancel()
			<-done
		}
		if err := c.journal.close(runErr != nil); err != nil {
			runErr = err
		}
	}()
	for !c.quit {
		c.draw(screen)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case res := <-done:
			if c.busy == "Cancelling" {
				res.err = context.Canceled
			}
			cancel()
			cancel = nil
			c.finish(res)
		case event, ok := <-events:
			if !ok {
				return errors.New("terminal closed")
			}
			switch ev := event.(type) {
			case *tcell.EventResize:
				w, h := screen.Size()
				if c.page == result || c.page == savedActivity {
					c.scroll = min(c.scroll, max(0, len(c.lines)-h+10))
					c.offset = min(c.offset, max(0, c.maxWidth-w+4))
				}
				if c.page == history {
					c.scroll = min(c.scroll, max(0, len(c.events)-h+10))
				}
				screen.Sync()
			case *tcell.EventError:
				return ev
			case *tcell.EventPaste:
				pasting = ev.Start()
			case *tcell.EventKey:
				if pasting && (ev.Key() != tcell.KeyRune || c.mode == "" && c.page != setupPage) {
					continue
				}
				if cancel != nil {
					if ev.Key() == tcell.KeyEscape || ev.Key() == tcell.KeyCtrlC {
						cancel()
						c.busy = "Cancelling"
					}
					continue
				}
				w, h := screen.Size()
				if (w < 52 || h < 16) && ev.Key() != tcell.KeyCtrlC && ev.Rune() != 'q' {
					continue
				}
				if c.page == reuse && ev.Rune() == 'y' && w < c.saved[c.pos].reviewWidth() {
					continue
				}
				c.key(ev, h)
				c.offset = min(c.offset, max(0, c.maxWidth-w+4))
				if c.agent != "" {
					if err := c.launchAgent(screen); err != nil {
						return err
					}
				}
				if work := c.work; work != nil {
					cancel = startWorker(ctx, work, done)
				}
			}
		}
	}
	return nil
}

func startWorker(ctx context.Context, work func(context.Context) completion, done chan<- completion) context.CancelFunc {
	worker, cancel := context.WithCancel(ctx)
	go func() {
		defer cancel()
		res := work(worker)
		if worker.Err() != nil {
			res.err = worker.Err()
		}
		done <- res
	}()
	return cancel
}
