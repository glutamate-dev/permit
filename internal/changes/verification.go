package changes

import "time"

// This bounds observation of a specific accepted write. It never grants
// permission, expires a review, retries a write, or proves rollout failure.
// Leave room for Kubernetes to report a default 600s progress deadline.
const ReadinessTimeout = 12 * time.Minute

const ReadinessInterval = 5 * time.Second

type WorkloadState string

const (
	Ready         WorkloadState = "ready"
	Progressing   WorkloadState = "progressing"
	RolloutFailed WorkloadState = "rollout_failed"
	CheckDrift    WorkloadState = "verify_drift"
	CheckUnknown  WorkloadState = "verify_unknown"
	CheckTimeout  WorkloadState = "verify_timeout"
)

func RecoveryCheckState(state WorkloadState) string {
	switch state {
	case RolloutFailed:
		return "restore_failed"
	case CheckDrift:
		return "restore_drift"
	case CheckTimeout:
		return "restore_timeout"
	default:
		return "restore_unknown"
	}
}
