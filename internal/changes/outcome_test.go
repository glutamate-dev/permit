package changes

import (
	"context"
	"fmt"
	"testing"
)

func TestWriteClassification(t *testing.T) {
	fingerprint := Digest("accepted update")
	for _, tc := range []struct {
		name, fingerprint          string
		err                        error
		forward, restore, accepted string
	}{
		{"accepted", fingerprint, nil, "verifying", "checking_restore", fingerprint},
		{"empty response", "", nil, "unconfirmed", "rollback_unconfirmed", ""},
		{"invalid fingerprint", "unexpected", nil, "unconfirmed", "rollback_unconfirmed", ""},
		{"timeout", fingerprint, context.DeadlineExceeded, "unconfirmed", "rollback_unconfirmed", ""},
		{"refused", "", fmt.Errorf("provider: %w", ErrWriteRejected), "denied", "rollback_denied", ""},
		{"drift", "", ErrDrift, "stale", "rollback_blocked", ""},
		{"inaccessible", "", ErrChangeState, "blocked", "rollback_blocked", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := ClassifyWrite(tc.err, tc.fingerprint)
			if out.Forward != tc.forward || out.Restore != tc.restore || out.Accepted != tc.accepted {
				t.Fatal(out)
			}
		})
	}
}
