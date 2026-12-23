package deployment

import (
	"encoding/json"
	"testing"

	"github.com/glutamate-dev/permit/internal/changes"
)

func TestReadiness(t *testing.T) {
	const failed = `"conditions":[{"type":"Progressing","status":"False","reason":"ProgressDeadlineExceeded"}]`
	const counts = `"replicas":2,"updatedReplicas":2,"readyReplicas":2,"availableReplicas":2`
	for _, tc := range []struct {
		name, status string
		count        int
		want         changes.WorkloadState
	}{
		{"not observed", `{}`, 2, changes.Progressing},
		{"old failure", `{"observedGeneration":9,` + failed + `}`, 2, changes.Progressing},
		{"old healthy", `{"observedGeneration":9,` + counts + `}`, 2, changes.Progressing},
		{"unavailable", `{"observedGeneration":10,"replicas":2,"readyReplicas":2,"updatedReplicas":2}`, 2, changes.Progressing},
		{"terminating", `{"observedGeneration":10,` + counts + `,"terminatingReplicas":1}`, 2, changes.Progressing},
		{"failed", `{"observedGeneration":10,` + failed + `}`, 2, changes.RolloutFailed},
		{"early failure", `{"observedGeneration":10,"conditions":[{"type":"Progressing","status":"False","reason":"ReplicaSetCreateError"}]}`, 2, changes.RolloutFailed},
		{"conflict", `{"observedGeneration":10,` + counts + `,` + failed + `}`, 2, changes.CheckUnknown},
		{"future", `{"observedGeneration":11,` + counts + `}`, 2, changes.CheckUnknown},
		{"negative", `{"observedGeneration":10,"updatedReplicas":-1}`, 2, changes.CheckUnknown},
		{"complete", `{"observedGeneration":10,` + counts + `}`, 2, changes.Ready},
		{"zero", `{"observedGeneration":10}`, 0, changes.Ready},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var d State
			d.Spec.Replicas = &tc.count
			d.Metadata.Generation = 10
			if err := json.Unmarshal([]byte(tc.status), &d.Status); err != nil {
				t.Fatal(err)
			}
			if got := d.readiness(); got != tc.want {
				t.Fatal(got)
			}
		})
	}
}
