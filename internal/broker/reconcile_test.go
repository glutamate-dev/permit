package broker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/testfixture"
	"github.com/glutamate-dev/permit/internal/trail"
)

func trailPage(next string, times ...time.Time) []byte {
	var events []string
	for _, at := range times {
		record := fmt.Sprintf(`{"eventID":"e-%d","eventTime":%q,"eventSource":"sns.amazonaws.com","eventName":"CreateTopic","awsRegion":"eu-central-1"}`, at.Unix(), at.Format(time.RFC3339))
		events = append(events, fmt.Sprintf(`{"CloudTrailEvent":%q}`, record))
	}
	return fmt.Appendf(nil, `{"Events":[%s],"NextToken":%q}`, strings.Join(events, ","), next)
}

func TestRecordedPages(t *testing.T) {
	until := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	since := until.Add(-24 * time.Hour)
	at := func(hours int) time.Time { return until.Add(-time.Duration(hours) * time.Hour) }
	pages := map[string][]byte{"": trailPage("two", at(1), at(2)), "two": trailPage("three"), "three": trailPage("", at(5))}
	stuck := map[string][]byte{"": trailPage("same", at(1)), "same": trailPage("same", at(2))}
	for name, tc := range map[string]struct {
		pages    map[string][]byte
		limit    int
		events   int
		since    time.Time
		complete bool
		problem  string
	}{
		"all pages, one empty": {pages, 100, 3, since, true, ""},
		"limit":                {pages, 2, 2, at(2), false, "shorter --since"},
		"fails halfway":        {map[string][]byte{"": pages[""]}, 100, 2, at(2), false, "limiting"},
		"fails at once":        {nil, 100, 0, until, false, "limiting"},
		"bad response":         {map[string][]byte{"": []byte("<html>")}, 100, 0, until, false, "unexpected"},
		"repeated page":        {stuck, 100, 2, at(2), false, "repeated"},
	} {
		progress := 0
		events, c := recordedIn("eu-central-1", since, until, tc.limit, func(token string) ([]byte, error) {
			if data, ok := tc.pages[token]; ok {
				return data, nil
			}
			return nil, errors.New("CloudTrail kept limiting the request rate")
		}, func(n int) { progress += n })
		if len(events) != tc.events || progress != tc.events || !c.Since.Equal(tc.since) || c.Complete != tc.complete ||
			(c.Problem == "") != tc.complete || !strings.Contains(c.Problem, tc.problem) {
			t.Errorf("%s: %d events, %+v", name, len(events), c)
		}
	}
}

func TestRecordedOperations(t *testing.T) {
	until := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	since := until.Add(-24 * time.Hour)
	names := []string{"Quiet", "Busy", "One", "Two", "Three"}
	run := func(fail string) ([]trail.Event, trail.Coverage) {
		return recordedOperations("eu-central-1", names, since, until, 2, func(name, token string) ([]byte, error) {
			switch {
			case name == fail:
				return nil, errors.New("no access")
			case name == "Busy":
				return trailPage("more", until.Add(-time.Hour), until.Add(-2*time.Hour)), nil
			case name == "Quiet":
				return trailPage(""), nil
			}
			return trailPage("", until.Add(-3*time.Hour)), nil
		}, func(int) {})
	}
	events, c := run("")
	if len(events) != 5 || c.Complete || c.Problem != "" || c.Operations != 5 || !c.Since.Equal(since) ||
		len(c.Cuts) != 1 || c.Cuts[0].Operation != "Busy" || !c.Cuts[0].Since.Equal(until.Add(-2*time.Hour)) {
		t.Fatal(len(events), c)
	}
	if events, c = run("Three"); len(events) != 0 || c.Complete || c.Problem != "no access" || !c.Since.Equal(until) {
		t.Fatal("a partial answer looks like a quiet account", len(events), c)
	}
}

func TestTrailLookup(t *testing.T) {
	home := testfixture.PhysicalDir(t)
	cli := filepath.Join(home, "fixture")
	script := func(body string) {
		t.Helper()
		if err := os.WriteFile(cli, []byte("#!/bin/sh\n"+body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	until := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	operation := ""
	lookup := func(ctx context.Context, token string) (string, error) {
		data, err := awscli.Changes(ctx, home, cli, testfixture.Scope, until.Add(-time.Hour), until, operation, token)
		return string(data), err
	}
	script(`echo "$AWS_RETRY_MODE $AWS_MAX_ATTEMPTS $AWS_SDK_UA_APP_ID $*"`)
	got, err := lookup(context.Background(), "")
	want := "adaptive 8 permit --profile test --region eu-central-1 --no-cli-pager --output json --color off cloudtrail lookup-events " +
		"--lookup-attributes AttributeKey=ReadOnly,AttributeValue=false --start-time 2026-12-30T11:00:00Z --end-time 2026-12-30T12:00:00Z --page-size 50 --max-items 100"
	if err != nil || strings.TrimSpace(got) != want {
		t.Fatal(got, err)
	}
	if got, err = lookup(context.Background(), "next"); err != nil || strings.TrimSpace(got) != want+" --starting-token next" {
		t.Fatal(got, err)
	}
	operation = "UpdateService"
	named := strings.Replace(want, "AttributeKey=ReadOnly,AttributeValue=false", "AttributeKey=EventName,AttributeValue=UpdateService", 1)
	if got, err = lookup(context.Background(), ""); err != nil || strings.TrimSpace(got) != named {
		t.Fatal(got, err)
	}
	for code, part := range map[string]string{
		"AccessDeniedException": "cloudtrail:LookupEvents", "ThrottlingException": "request rate",
		"UnrecognizedClientException": "switched off", "ExpiredToken": "expired", "SomethingNew": "lookup failed",
	} {
		script(fmt.Sprintf("echo 'aws: [ERROR]: An error occurred (%s) when calling the LookupEvents operation: role PRIVATE' >&2; exit 254", code))
		if got, err := lookup(context.Background(), ""); err == nil || got != "" || !strings.Contains(err.Error(), part) || strings.Contains(err.Error(), "PRIVATE") {
			t.Error(code, got, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := lookup(ctx, ""); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatal(err)
	}
}

// Take real change sets through the queue, then read back what was sent.
func TestRecordedWrites(t *testing.T) {
	start := time.Now().Add(-time.Second)
	f := newChangeFixture(t)
	r := f.request(t, "propose", mixedChange)
	if writes, _, err := SentWrites(f.q.home, testfixture.Scope.Account, start); err != nil || len(writes) != 0 {
		t.Fatal("a proposal is not a write", writes, err)
	}
	decideForTest(t, f.q, r.ID, "approve")
	f.q.poll(context.Background())
	f.q.poll(context.Background())
	if len(f.writes) != 3 {
		t.Fatal(f.writes)
	}
	writes, unreadable, err := SentWrites(f.q.home, testfixture.Scope.Account, start)
	if err != nil || unreadable != 0 || len(writes) != 3 {
		t.Fatal(writes, unreadable, err)
	}
	for i, name := range []string{"api", "worker", "queue"} {
		w := writes[i]
		if w.Name != name || w.Change != r.ID || w.Cluster != "demo" || w.Region != "eu-central-1" || !w.Accepted || w.Until.Before(w.From) {
			t.Errorf("%+v", w)
		}
	}
	report := trail.Reconcile(trail.Report{Until: time.Now()}, nil, writes)
	if len(report.Unchecked) != 3 || len(report.Missing) != 0 {
		t.Fatal(report)
	}
	for name, args := range map[string]struct {
		account string
		since   time.Time
	}{"other account": {"999999999999", start}, "later window": {testfixture.Scope.Account, time.Now().Add(time.Hour)}} {
		if writes, _, err := SentWrites(f.q.home, args.account, args.since); err != nil || len(writes) != 0 {
			t.Error(name, writes, err)
		}
	}
	// Damage at the end keeps what came before and is reported.
	if _, err := f.q.j.File.WriteString(`{"kind":`); err != nil {
		t.Fatal(err)
	}
	if writes, unreadable, err := SentWrites(f.q.home, testfixture.Scope.Account, start); err != nil || len(writes) != 3 || unreadable != 1 {
		t.Fatal(writes, unreadable, err)
	}
	// Without the saved plan the target is unknown. Say so, never guess.
	plans, err := filepath.Glob(f.q.j.File.Name() + ".*.json")
	if err != nil || len(plans) != 1 || os.Remove(plans[0]) != nil {
		t.Fatal(plans, err)
	}
	if writes, unreadable, err := SentWrites(f.q.home, testfixture.Scope.Account, start); err != nil || len(writes) != 0 || unreadable != 1 {
		t.Fatal(writes, unreadable, err)
	}
	if writes, unreadable, err := SentWrites(t.TempDir(), testfixture.Scope.Account, start); err != nil || len(writes)+unreadable != 0 {
		t.Fatal(writes, unreadable, err)
	}
}

func TestRecordedWriteOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*changeFixture)
		want string
	}{
		{"lost reply", func(f *changeFixture) { f.fail = "worker" }, "api=true worker=false"},
		{"refused, then restored", func(f *changeFixture) { f.deny = "worker" }, "api=true api=true"},
	} {
		f := newChangeFixture(t)
		tc.set(f)
		r := f.request(t, "propose", mixedChange)
		decideForTest(t, f.q, r.ID, "approve")
		f.q.poll(context.Background())
		writes, _, err := SentWrites(f.q.home, testfixture.Scope.Account, time.Time{})
		var got []string
		for _, w := range writes {
			got = append(got, fmt.Sprintf("%s=%t", w.Name, w.Accepted))
		}
		if err != nil || strings.Join(got, " ") != tc.want {
			t.Error(tc.name, got, err, f.request(t, "status", r.ID))
		}
	}
}
