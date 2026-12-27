package console

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"github.com/gdamore/tcell/v2"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
)

const (
	permissions   = "Rules"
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
	accessPage    = "Permissions"
	accessRules   = "Permission rules"
	consentPage   = "Confirm access"
	pickPage      = "Grants"
	formPage      = "New grant"
)

// State belongs to the event loop. Workers only receive copies of the request.
type Console struct {
	draftPreset                    string
	project                        *settings.Project
	home, cwd                      string
	Scope                          aws.Scope
	setupOnly                      bool
	page, back, mode, text, notice string
	draft                          [4]string
	role                           aws.Role
	field, pos, scroll             int
	filter                         string
	choices, lines, events         []string
	hints                          map[string]settings.ProfileHint
	draftProfile                   string
	saved                          []aws.Scope
	StartAfter                     string
	Ready                          bool // the operator chose to start
	access                         accessState
	catalog                        map[string]aws.Operation
	offset, cursor                 int
	maxWidth                       int
	title, agent                   string
	quit                           bool
	work                           func(context.Context) completion
	busy                           string
	journal                        *audit.Journal
	timeline                       bool
}

type completion struct {
	role  aws.Role
	err   error
	data  []byte
	names []string
}

func New(home, cwd string, s aws.Scope, setupOnly bool) *Console {
	c := &Console{home: home, cwd: cwd, Scope: s, setupOnly: setupOnly, page: browse}
	if setupOnly || s.Profile == "" {
		c.startSetup()
	}
	c.catalog = s.Reads()
	return c
}

func (c *Console) finish(r completion) {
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
	case formPage:
		c.switchOn()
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
			if r.role.ID != s.RoleID {
				c.notice = "Role mismatch · nothing saved"
				return
			}
			c.saveScope(s)
			return
		}
		// Account-only settings need explicit review of the current identity.
		c.draft = [4]string{s.Profile, s.Account, s.Region, aws.ClusterInput(s.Cluster)}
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

func (c *Console) launchAgent(screen tcell.Screen) error {
	agent := c.agent
	c.agent = ""
	if err := session.CheckWorkspace(c.home, c.cwd); err != nil {
		return err
	}
	if err := screen.Suspend(); err != nil {
		return err
	}
	c.record("start", agent)
	err := broker.RunSession(c.home, c.cwd, agent, nil, c, nil)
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

func (c *Console) Run() (runErr error) {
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
		if c.setupOnly && c.StartAfter == "" && c.notice != "" && c.page == browse {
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
		if err := c.journal.Close(runErr != nil); err != nil {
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
				if c.page == result || c.page == savedActivity || c.page == permissions {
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
				if pasting && (ev.Key() != tcell.KeyRune || c.mode == "" && c.page != setupPage && c.page != formPage) {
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
				if ev.Rune() == 'y' && w < c.reviewWidth() {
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
