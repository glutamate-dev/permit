package broker

import (
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/trail"
)

// These limits keep a region's lookup to about four minutes.
const (
	maxRecorded     = 20000
	maxPerOperation = 5000
	lookupWorkers   = 3
)

// RecordedChanges reads every recorded change in the given regions after
// checking the account. A region that cannot be read in full says so in its
// coverage. The regions have separate rate limits and run side by side.
// With operations, it looks up only those names.
func RecordedChanges(ctx context.Context, home string, s aws.Scope, regions, operations []string, since, until time.Time, progress func(total int)) ([]trail.Event, []trail.Coverage, error) {
	if _, err := VerifyIdentity(ctx, home, s); err != nil {
		return nil, nil, err
	}
	cli, err := awscli.TrustedCLI()
	if err != nil {
		return nil, nil, err
	}
	var total atomic.Int64
	var wait sync.WaitGroup
	found := make([][]trail.Event, len(regions))
	coverage := make([]trail.Coverage, len(regions))
	for i, region := range regions {
		target := s
		target.Region = region
		wait.Add(1)
		go func() {
			defer wait.Done()
			page := func(operation, token string) ([]byte, error) {
				return awscli.Changes(ctx, home, cli, target, since, until, operation, token)
			}
			add := func(n int) { progress(int(total.Add(int64(n)))) }
			if len(operations) > 0 {
				found[i], coverage[i] = recordedOperations(region, operations, since, until, maxPerOperation, page, add)
			} else {
				found[i], coverage[i] = recordedIn(region, since, until, maxRecorded, func(token string) ([]byte, error) { return page("", token) }, add)
			}
		}()
	}
	wait.Wait()
	var events []trail.Event
	for _, list := range found {
		events = append(events, list...)
	}
	return events, coverage, nil
}

const limitReached = "stopped at the limit for one report. Use --focus or a shorter --since"

// A focused lookup either answers for every name or for none of them. A
// partial list would look like a quiet account.
func recordedOperations(region string, operations []string, since, until time.Time, limit int, page func(operation, token string) ([]byte, error), progress func(int)) ([]trail.Event, trail.Coverage) {
	cover := trail.Coverage{Region: region, Since: since, Complete: true, Operations: len(operations)}
	var events []trail.Event
	var mu sync.Mutex
	var wait sync.WaitGroup
	next := 0
	take := func() (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		if next == len(operations) || cover.Problem != "" {
			return "", false
		}
		next++
		return operations[next-1], true
	}
	for range lookupWorkers {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for name, ok := take(); ok; name, ok = take() {
				found, c := recordedIn(region, since, until, limit, func(token string) ([]byte, error) { return page(name, token) }, progress)
				mu.Lock()
				events = append(events, found...)
				cover.Unreadable += c.Unreadable
				if c.Problem == limitReached {
					cover.Complete = false
					cover.Cuts = append(cover.Cuts, trail.Cut{Operation: name, Since: c.Since})
				} else if !c.Complete {
					cover.Problem = c.Problem
				}
				mu.Unlock()
			}
		}()
	}
	wait.Wait()
	if cover.Problem != "" {
		return nil, trail.Coverage{Region: region, Since: until, Operations: len(operations), Problem: cover.Problem}
	}
	slices.SortFunc(cover.Cuts, func(a, b trail.Cut) int { return strings.Compare(a.Operation, b.Operation) })
	return events, cover
}

// CloudTrail returns the newest events first. After an early stop, only the
// time since the oldest event received is covered.
func recordedIn(region string, since, until time.Time, limit int, page func(token string) ([]byte, error), progress func(int)) ([]trail.Event, trail.Coverage) {
	cover := trail.Coverage{Region: region, Since: until}
	var events []trail.Event
	received := 0
	for token := ""; ; {
		data, err := page(token)
		if err != nil {
			cover.Problem = err.Error()
			return events, cover
		}
		batch, next, unreadable, err := trail.Parse(data)
		if err != nil {
			cover.Problem = err.Error()
			return events, cover
		}
		events = append(events, batch...)
		cover.Unreadable += unreadable
		received += len(batch) + unreadable
		if len(batch) > 0 {
			if oldest := batch[len(batch)-1].At; oldest.Before(cover.Since) {
				cover.Since = oldest
			}
		}
		progress(len(batch))
		switch {
		case next == "":
			cover.Since, cover.Complete = since, true
			return events, cover
		case next == token:
			cover.Problem = "CloudTrail repeated a page"
			return events, cover
		case received >= limit:
			cover.Problem = limitReached
			return events, cover
		}
		token = next
	}
}
