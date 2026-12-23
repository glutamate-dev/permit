package ecs

import (
	"encoding/json"
	"testing"

	"github.com/glutamate-dev/permit/internal/changes"
)

func TestReadinessRequiresMatchingPrimaryAndCompleteCounts(t *testing.T) {
	const service = `{"taskDefinition":"worker:7","desiredCount":3,"runningCount":3,"pendingCount":0,"deployments":[{"id":"d-1","status":"PRIMARY","taskDefinition":"worker:7","rolloutState":"COMPLETED"}]}`
	for _, tc := range []struct {
		name   string
		mutate func(*State)
		want   changes.WorkloadState
	}{
		{"complete", func(*State) {}, changes.Ready},
		{"missing count", func(s *State) { s.PendingCount = nil }, changes.CheckUnknown},
		{"wrong task", func(s *State) { s.Deployments[0].TaskDefinition = "worker:8" }, changes.CheckUnknown},
		{"multiple primaries", func(s *State) { s.Deployments = append(s.Deployments, s.Deployments[0]) }, changes.CheckUnknown},
		{"provider failure", func(s *State) { s.Deployments[0].RolloutState = "FAILED" }, changes.RolloutFailed},
		{"other state", func(s *State) { s.Deployments[0].RolloutState = "NEW" }, changes.CheckUnknown},
		{"running short", func(s *State) { *s.RunningCount = 2 }, changes.Progressing},
		{"work pending", func(s *State) { *s.PendingCount = 1 }, changes.Progressing},
		{"in progress", func(s *State) { s.Deployments[0].RolloutState = "IN_PROGRESS" }, changes.Progressing},
		{"draining previous deployment", func(s *State) {
			old := s.Deployments[0]
			old.ID = "d-0"
			old.Status = "ACTIVE"
			s.Deployments = append(s.Deployments, old)
		}, changes.Progressing},
		{"zero desired", func(s *State) { *s.DesiredCount = 0; *s.RunningCount = 0 }, changes.Ready},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s State
			if err := json.Unmarshal([]byte(service), &s); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&s)
			if got := s.readiness(); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}
