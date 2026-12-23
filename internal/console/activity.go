package console

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
)

func (c *Console) record(status, key string) {
	c.addEvent(fmt.Sprintf("%s   %-9s %s", time.Now().UTC().Format("15:04:05"), status, key))
}

func (c *Console) addEvent(event string) {
	c.events = append(c.events, event)
	if len(c.events) > 200 {
		c.events = c.events[1:]
	}
}

// The broker emits only catalog names, timestamps and outcomes.
func (c *Console) Write(p []byte) (int, error) {
	c.addEvent(strings.TrimSpace(string(p)))
	return len(p), nil
}

func (c *Console) loadSessions() {
	home, timeline := c.home, c.timeline
	c.busy = "Loading recent sessions"
	c.work = func(ctx context.Context) completion {
		report, err := audit.ReadActivity(home, time.Now().Add(-24*time.Hour), timeline)
		return completion{data: []byte(report.Text()), err: err}
	}
}

func (c *Console) showLines(page, text string) {
	c.lines = strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	c.maxWidth = 0
	for _, line := range c.lines {
		c.maxWidth = max(c.maxWidth, len([]rune(line)))
	}
	c.scroll, c.offset = 0, 0
	c.page = page
}
