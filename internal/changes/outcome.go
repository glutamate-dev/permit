package changes

import (
	"errors"

	"github.com/glutamate-dev/permit/internal/policy"
)

// A recheck happens before dispatch. Only confirmed drift can trigger
// automatic recovery of earlier steps. An unreadable target stops the set.
func RecheckFailure(err error) string {
	if errors.Is(err, ErrDrift) {
		return "stale"
	}
	return "blocked"
}

// WriteOutcome uses the same evidence for a forward write and a restore.
// A provider acceptance starts observation. It cannot establish readiness.
type WriteOutcome struct {
	Forward  string
	Restore  string
	Accepted string
}

func ClassifyWrite(err error, fingerprint string) WriteOutcome {
	switch {
	case errors.Is(err, ErrDrift):
		return WriteOutcome{Forward: "stale", Restore: "rollback_blocked"}
	case errors.Is(err, ErrChangeState):
		return WriteOutcome{Forward: "blocked", Restore: "rollback_blocked"}
	case errors.Is(err, ErrWriteRejected):
		return WriteOutcome{Forward: "denied", Restore: "rollback_denied"}
	case err == nil && policy.DigestPattern.MatchString(fingerprint):
		return WriteOutcome{Forward: "verifying", Restore: "checking_restore", Accepted: fingerprint}
	default:
		return WriteOutcome{Forward: "unconfirmed", Restore: "rollback_unconfirmed"}
	}
}
