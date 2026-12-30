package broker

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/trail"
)

// maxRecorded bounds one region's lookup to about four minutes.
const maxRecorded = 20000

// RecordedChanges reads every recorded change in the given regions after
// checking the account. A region that cannot be read in full says so in its
// coverage. The regions have separate rate limits and run side by side.
func RecordedChanges(ctx context.Context, home string, s aws.Scope, regions []string, since, until time.Time, progress func(total int)) ([]trail.Event, []trail.Coverage, error) {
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
			found[i], coverage[i] = recordedIn(region, since, until, maxRecorded, func(token string) ([]byte, error) {
				return awscli.Changes(ctx, home, cli, target, since, until, token)
			}, func(n int) { progress(int(total.Add(int64(n)))) })
		}()
	}
	wait.Wait()
	var events []trail.Event
	for _, list := range found {
		events = append(events, list...)
	}
	return events, coverage, nil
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
			cover.Problem = "stopped at the limit for one report. Use a shorter --since"
			return events, cover
		}
		token = next
	}
}
