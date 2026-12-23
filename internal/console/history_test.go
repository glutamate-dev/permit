package console

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestSessionHistory(t *testing.T) {
	home := t.TempDir()
	j := testfixture.Journal(t, home)
	b := broker.NewAWS(testfixture.Scope, testfixture.Read)
	for _, line := range []string{
		"ecs list-clusters", "ecs describe-services --cluster demo --services api",
		"ecs service-status --cluster demo",
		"ecs list-services --cluster SECRET", "ecs update-service --cluster demo --service SECRET",
		"SECRET PRIVATE", "ecs describe-services --cluster demo", "ec2 describe-instances",
	} {
		b.Tracked(strings.Fields(line), j)
	}
	if err := j.Close(false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(j.File.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"name":"api"`) {
		t.Fatal("missing service name")
	}
	for _, secret := range []string{"SECRET", "PRIVATE", "--service SECRET", "000000000000", "runningCount", "/private", "arn:", "FAILED"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("logged %s in %s", secret, data)
		}
	}
	r := testfixture.Sessions(t, home)
	if len(r.Sessions) != 1 || r.Unreadable != 0 {
		t.Fatal(r)
	}
	s := r.Sessions[0]
	if s.State != "closed" || s.Services != 2 || s.Reads != 3 || s.Invalid != 1 || s.Blocked != 3 || s.Failed != 1 || s.Agent != "codex" {
		t.Fatal(s)
	}
	for _, word := range []string{"blocked (policy)", "ecs update-service", "invalid input", "eu-central-1", "2 service rows returned"} {
		if !strings.Contains(r.Text(), word) {
			t.Error(word, r.Text())
		}
	}
	js, err := json.Marshal(r)
	if err != nil || !strings.Contains(string(js), `"agent":"codex"`) || strings.Contains(string(js), `"name":"api"`) {
		t.Fatal(err, string(js))
	}
	empty, err := audit.ReadActivity(home, time.Now().Add(time.Hour), false)
	if err != nil || len(empty.Sessions) != 0 {
		t.Fatal(empty, err)
	}
	c := New(home, "/private/repo", testfixture.Scope, false)
	press(c, "ah")
	if c.work == nil {
		t.Fatal("no loader")
	}
	c.finish(c.work(context.Background()))
	if c.page != savedActivity || !strings.Contains(render(t, c, 80, 30), "ecs update-service") {
		t.Fatal(c.lines)
	}
	press(c, "t")
	c.finish(c.work(context.Background()))
	if !c.timeline || !strings.Contains(render(t, c, 80, 30), "Events · UTC") {
		t.Fatal(c.lines)
	}
	press(c, "\x1b")
	if c.page != history {
		t.Fatal(c.page)
	}
}
