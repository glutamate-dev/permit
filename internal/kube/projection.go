package kube

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

var errKubeResult = errors.New("Unexpected or out-of-scope Kubernetes response")

type kubeContainer struct {
	Name string `json:"name"`
}

type kubeState struct {
	Running *struct{} `json:"running,omitempty"`
	Waiting *struct {
		Reason string `json:"reason,omitempty"`
	} `json:"waiting,omitempty"`
	Terminated *struct {
		Reason   string `json:"reason,omitempty"`
		ExitCode int32  `json:"exitCode"`
	} `json:"terminated,omitempty"`
}

type kubeContainerStatus struct {
	Name         string     `json:"name"`
	Ready        bool       `json:"ready"`
	RestartCount int32      `json:"restartCount"`
	State        *kubeState `json:"state,omitempty"`
	LastState    *kubeState `json:"lastState,omitempty"`
}

type kubeCondition struct {
	Type   string `json:"type"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

type kubeOwner struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Controller bool   `json:"controller"`
}

func (o kubeOwner) workload() bool {
	if !o.Controller || !ValidName(o.Name) {
		return false
	}
	for _, k := range kubeResources {
		if k.kind == o.Kind && k.version == o.APIVersion {
			return true
		}
	}
	return false
}

// Controllers can supply arbitrary strings, even for "reason". Keep known
// diagnostic codes without forwarding messages or custom readiness gates.
func kubeReason(s string) string {
	switch s {
	case "CrashLoopBackOff", "ErrImagePull", "ImagePullBackOff", "InvalidImageName",
		"CreateContainerConfigError", "CreateContainerError", "RunContainerError",
		"ContainerCreating", "PodInitializing", "OOMKilled", "Completed", "Error",
		"Evicted", "NodeLost", "DeadlineExceeded", "BackoffLimitExceeded",
		"Unschedulable", "ContainersNotReady", "ContainersNotInitialized",
		"ProgressDeadlineExceeded", "MinimumReplicasUnavailable", "FailedCreate":
		return s
	}
	return ""
}

// Decode only operational fields. Never expose the raw spec, arbitrary
// annotations, conditions' messages, environment, commands or addresses.
type kubeObject struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name       string      `json:"name"`
		Namespace  string      `json:"namespace"`
		Generation int64       `json:"generation,omitempty"`
		Created    *time.Time  `json:"creationTimestamp,omitempty"`
		Owners     []kubeOwner `json:"ownerReferences,omitempty"`
	} `json:"metadata"`
	Spec struct {
		Replicas       *int32          `json:"replicas,omitempty"`
		Containers     []kubeContainer `json:"containers,omitempty"`
		InitContainers []kubeContainer `json:"initContainers,omitempty"`
		Suspend        *bool           `json:"suspend,omitempty"`
	} `json:"spec"`
	Status struct {
		StartTime              *time.Time            `json:"startTime,omitempty"`
		CompletionTime         *time.Time            `json:"completionTime,omitempty"`
		LastScheduleTime       *time.Time            `json:"lastScheduleTime,omitempty"`
		LastSuccessfulTime     *time.Time            `json:"lastSuccessfulTime,omitempty"`
		Phase                  string                `json:"phase,omitempty"`
		Reason                 string                `json:"reason,omitempty"`
		ObservedGeneration     int64                 `json:"observedGeneration,omitempty"`
		Replicas               *int32                `json:"replicas,omitempty"`
		ReadyReplicas          *int32                `json:"readyReplicas,omitempty"`
		AvailableReplicas      *int32                `json:"availableReplicas,omitempty"`
		UpdatedReplicas        *int32                `json:"updatedReplicas,omitempty"`
		UnavailableReplicas    *int32                `json:"unavailableReplicas,omitempty"`
		DesiredNumberScheduled *int32                `json:"desiredNumberScheduled,omitempty"`
		NumberReady            *int32                `json:"numberReady,omitempty"`
		UpdatedNumberScheduled *int32                `json:"updatedNumberScheduled,omitempty"`
		Succeeded              *int32                `json:"succeeded,omitempty"`
		Failed                 *int32                `json:"failed,omitempty"`
		Conditions             []kubeCondition       `json:"conditions,omitempty"`
		ContainerStatuses      []kubeContainerStatus `json:"containerStatuses,omitempty"`
		InitContainerStatuses  []kubeContainerStatus `json:"initContainerStatuses,omitempty"`
	} `json:"status"`
}

func (r Request) filter(o *kubeObject) bool {
	if o.Kind != r.kind || o.APIVersion != r.version || o.Metadata.Namespace != r.namespace || !ValidName(o.Metadata.Name) ||
		r.Name != "" && o.Metadata.Name != r.Name || !slices.Contains([]string{"", "Pending", "Running", "Succeeded", "Failed", "Unknown"}, o.Status.Phase) {
		return false
	}
	o.Metadata.Owners = slices.DeleteFunc(o.Metadata.Owners, func(owner kubeOwner) bool { return !owner.workload() })
	for _, c := range slices.Concat(o.Spec.Containers, o.Spec.InitContainers) {
		if !Label.MatchString(c.Name) {
			return false
		}
	}
	for _, c := range slices.Concat(o.Status.ContainerStatuses, o.Status.InitContainerStatuses) {
		if !Label.MatchString(c.Name) {
			return false
		}
		for _, state := range []*kubeState{c.State, c.LastState} {
			if state == nil {
				continue
			}
			if state.Waiting != nil {
				state.Waiting.Reason = kubeReason(state.Waiting.Reason)
			}
			if state.Terminated != nil {
				state.Terminated.Reason = kubeReason(state.Terminated.Reason)
			}
		}
	}
	o.Status.Reason = kubeReason(o.Status.Reason)
	conditions := o.Status.Conditions[:0]
	for _, c := range o.Status.Conditions {
		switch c.Type {
		case "PodScheduled", "PodReadyToStartContainers", "Initialized", "ContainersReady", "Ready", "DisruptionTarget",
			"Available", "Progressing", "ReplicaFailure", "Complete", "Failed", "FailureTarget", "SuccessCriteriaMet", "Suspended":
		default:
			continue
		}
		if !slices.Contains([]string{"True", "False", "Unknown"}, c.Status) {
			return false
		}
		c.Reason = kubeReason(c.Reason)
		conditions = append(conditions, c)
	}
	o.Status.Conditions = conditions
	return true
}

func (r Request) Project(data []byte) ([]byte, error) {
	if r.Tail > 0 {
		truncated := len(data) >= LogBytes
		if len(data) > LogBytes {
			data = data[len(data)-LogBytes:]
		}
		for len(data) > 0 && !utf8.RuneStart(data[0]) {
			data = data[1:]
		}
		if !utf8.Valid(data) {
			return nil, errKubeResult
		}
		lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
		if len(data) == 0 {
			lines = []string{}
		}
		if len(lines) >= r.Tail {
			lines = lines[len(lines)-r.Tail:]
			truncated = true
		}
		return json.Marshal(map[string]any{"lines": lines, "_permitTruncated": truncated})
	}
	if r.Name != "" {
		var obj kubeObject
		if json.Unmarshal(data, &obj) != nil || !r.filter(&obj) {
			return nil, errKubeResult
		}
		return json.Marshal(obj)
	}
	var list struct {
		APIVersion, Kind string
		Metadata         struct{ Continue string }
		Items            []json.RawMessage
	}
	if json.Unmarshal(data, &list) != nil || list.Kind != r.kind+"List" || list.APIVersion != r.version || list.Items == nil {
		return nil, errKubeResult
	}
	items := make([]kubeObject, min(len(list.Items), maxObjects))
	for i := range items {
		obj := &items[i]
		if json.Unmarshal(list.Items[i], obj) != nil {
			return nil, errKubeResult
		}
		// Native lists commonly omit per-item type metadata.
		if obj.Kind == "" {
			obj.Kind = r.kind
		}
		if obj.APIVersion == "" {
			obj.APIVersion = r.version
		}
		if !r.filter(obj) {
			return nil, errKubeResult
		}
	}
	return json.Marshal(map[string]any{"apiVersion": r.version, "kind": list.Kind, "items": items, "_permitTruncated": list.Metadata.Continue != "" || len(list.Items) > maxObjects})
}
