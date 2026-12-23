// Package deployment checks Kubernetes Deployment rollouts and restoration.
package deployment

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/kube"
	"github.com/glutamate-dev/permit/internal/policy"
)

type Target struct {
	Namespace string
	Current   func() bool
	Get       func(context.Context, string) ([]byte, error)
	Patch     func(context.Context, string, []byte) ([]byte, error)
}

const restartKey = "kubectl.kubernetes.io/restartedAt"

// These fields never pass through the workload read projection.
type State struct {
	APIVersion, Kind string
	Metadata         struct {
		Namespace, Name, UID, ResourceVersion string
		Generation                            int64
		DeletionTimestamp                     *string
	}
	Spec struct {
		Replicas *int
		Paused   bool
		Strategy struct{ Type string }
		Template struct {
			Metadata *struct{ Annotations map[string]string }
			Spec     struct {
				Containers []struct{ Name, Image string }
			}
		}
	}
	Status *readiness `json:",omitempty"`
}

type readiness struct {
	ObservedGeneration                       int64
	Replicas, UpdatedReplicas                int
	ReadyReplicas, AvailableReplicas         int
	UnavailableReplicas, TerminatingReplicas int
	Conditions                               []struct{ Type, Status, Reason string }
}

func (d State) readiness() changes.WorkloadState {
	s := d.Status
	if s == nil || s.ObservedGeneration < d.Metadata.Generation {
		return changes.Progressing
	}
	if s.ObservedGeneration != d.Metadata.Generation || d.Spec.Replicas == nil ||
		min(s.Replicas, s.ReadyReplicas, s.AvailableReplicas, s.UpdatedReplicas, s.UnavailableReplicas, s.TerminatingReplicas) < 0 {
		return changes.CheckUnknown
	}
	n := *d.Spec.Replicas
	complete := s.Replicas == n && s.UpdatedReplicas == n && s.ReadyReplicas == n &&
		s.AvailableReplicas == n && s.UnavailableReplicas == 0 && s.TerminatingReplicas == 0
	seen, failed := false, false
	for _, c := range s.Conditions {
		if c.Type != "Progressing" {
			continue
		}
		if seen {
			return changes.CheckUnknown
		}
		seen = true
		switch {
		case c.Status == "True":
		case c.Status == "False" && (c.Reason == "ProgressDeadlineExceeded" || c.Reason == "ReplicaSetCreateError") && !complete:
			failed = true
		default:
			return changes.CheckUnknown
		}
	}
	if failed {
		return changes.RolloutFailed
	}
	if complete {
		return changes.Ready
	}
	return changes.Progressing
}

func (d State) matches(namespace, name string) bool {
	m := d.Metadata
	return d.Kind == "Deployment" && d.APIVersion == "apps/v1" && m.Namespace == namespace && m.Name == name &&
		m.DeletionTimestamp == nil && m.Generation > 0 && m.UID != "" && len(m.UID) <= 128 && m.ResourceVersion != "" && len(m.ResourceVersion) <= 128 &&
		d.Spec.Replicas != nil && *d.Spec.Replicas >= 0 && len(d.Spec.Template.Spec.Containers) > 0
}

type PatchOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

func (k Target) Inspect(ctx context.Context, s changes.Spec, created time.Time) (changes.Prepared, error) {
	return k.Prepare(ctx, s, created, nil)
}

// Status updates can advance resourceVersion without changing the Deployment.
// Check the UID, generation and expected spec, then test the latest version
// atomically in each patch. Health is checked after the write so that an
// operator can approve a fix to a degraded Deployment.
func (d State) configuration() string {
	d.Metadata.ResourceVersion = ""
	d.Status = nil
	return changes.Digest(d)
}

func (d State) expected(s changes.Spec, index int, stamp string) string {
	d.Metadata.Generation++
	if s.Count != nil {
		d.Spec.Replicas = s.Count
	}
	if index >= 0 {
		containers := slices.Clone(d.Spec.Template.Spec.Containers)
		containers[index].Image = s.Version
		d.Spec.Template.Spec.Containers = containers
	}
	if s.Restart {
		annotations := map[string]string{}
		if meta := d.Spec.Template.Metadata; meta != nil && meta.Annotations != nil {
			annotations = maps.Clone(meta.Annotations)
		}
		annotations[restartKey] = stamp
		d.Spec.Template.Metadata = &struct{ Annotations map[string]string }{annotations}
	}
	return d.configuration()
}

func (k Target) live(ctx context.Context, name string) (State, error) {
	var d State
	if ctx.Err() != nil || !k.Current() {
		return d, changes.ErrDrift
	}
	ns := k.Namespace
	raw, err := k.Get(ctx, name)
	if err != nil {
		return d, err
	}
	if json.Unmarshal(raw, &d) != nil || !d.matches(ns, name) {
		return d, changes.ErrChangeState
	}
	return d, nil
}

func (k Target) Prepare(ctx context.Context, s changes.Spec, created time.Time, restore *changes.Restoration) (changes.Prepared, error) {
	var zero changes.Prepared
	if !s.Valid() || s.Platform != "kube" {
		return zero, changes.ErrDrift
	}
	ns := k.Namespace
	d, err := k.live(ctx, s.Name)
	if err != nil {
		return zero, err
	}
	if d.Spec.Paused && (s.Restart || s.Version != "") {
		return zero, changes.ErrChangeState
	}
	if restore != nil && (d.configuration() != restore.Original.Target ||
		restore.Accepted != "" && d.configuration() != restore.Accepted ||
		restore.RequireFailure && d.readiness() != changes.RolloutFailed) {
		return zero, changes.ErrDrift
	}
	// The API server must check both identity and version as part of the
	// same JSON patch that changes the deployment.
	ops := []PatchOperation{
		{"test", "/metadata/uid", d.Metadata.UID},
		{"test", "/metadata/resourceVersion", d.Metadata.ResourceVersion},
	}
	view := changes.Preview{Spec: s, Before: *d.Spec.Replicas, State: d.configuration()}
	if s.Restart || s.Version != "" {
		switch d.Spec.Strategy.Type {
		case "Recreate":
			view.Details = append(view.Details, "WARNING · Recreate stops old pods before starting replacements.")
		case "", "RollingUpdate":
		default:
			return zero, changes.ErrChangeState
		}
	}
	for _, c := range d.Spec.Template.Spec.Containers {
		if c.Name == s.Container && s.Version != "" {
			continue
		}
		if !kube.Label.MatchString(c.Name) || changes.ImageParts(c.Image) == nil {
			view.Details = append(view.Details, "WARNING · Check an unrecognized image reference on the host.")
			continue
		}
		view.Details = append(view.Details, "Current container "+c.Name+" = "+c.Image)
	}
	count := view.Before
	if s.Count != nil {
		count = *s.Count
		if count == view.Before {
			return zero, changes.ErrNoEffect
		}
		ops = append(ops, PatchOperation{"replace", "/spec/replicas", count})
	}
	index := -1
	if s.Version != "" {
		for i, c := range d.Spec.Template.Spec.Containers {
			if c.Name != s.Container {
				continue
			}
			if index != -1 {
				return zero, changes.ErrChangeState
			}
			index = i
			view.Current = c.Image
		}
		old := changes.ImageParts(view.Current)
		if index < 0 || old == nil || old[1] != changes.ImageParts(s.Version)[1] {
			return zero, policy.ScopeError("Use an existing container and its current image repository")
		}
		if view.Current == s.Version {
			return zero, changes.ErrNoEffect
		}
		ops = append(ops, PatchOperation{"replace", fmt.Sprintf("/spec/template/spec/containers/%d/image", index), s.Version})
	}
	stamp := created.UTC().Format(time.RFC3339Nano)
	if s.Restart {
		meta := d.Spec.Template.Metadata
		path := "/spec/template/metadata/annotations"
		annotation := map[string]string{restartKey: stamp}
		switch {
		case meta == nil:
			ops = append(ops, PatchOperation{"add", "/spec/template/metadata", map[string]any{"annotations": annotation}})
		case meta.Annotations == nil:
			ops = append(ops, PatchOperation{"add", path, annotation})
		case meta.Annotations[restartKey] == stamp:
			return zero, changes.ErrNoEffect
		default:
			ops = append(ops, PatchOperation{"add", path + "/kubectl.kubernetes.io~1restartedAt", stamp})
		}
		view.Details = append(view.Details, "Pod template restart marker "+stamp)
	}
	patch, err := json.Marshal(ops)
	if err != nil {
		return zero, changes.ErrChangeState
	}
	view.Target = d.expected(s, index, stamp)
	var accepted string
	observe := func(ctx context.Context) changes.WorkloadState {
		live, err := k.live(ctx, s.Name)
		if err != nil || accepted == "" || !k.Current() {
			return changes.CheckUnknown
		}
		if live.configuration() != accepted {
			return changes.CheckDrift
		}
		return live.readiness()
	}
	return changes.Prepared{Preview: view, Accepted: func() string { return accepted }, Observe: observe, Apply: func() error {
		if ctx.Err() != nil || !k.Current() || k.Patch == nil {
			return changes.ErrDrift
		}
		out, err := k.Patch(ctx, s.Name, patch)
		if err != nil {
			return err
		}
		var updated State
		if json.Unmarshal(out, &updated) != nil || !updated.matches(ns, s.Name) ||
			updated.Metadata.UID != d.Metadata.UID || updated.Metadata.ResourceVersion == d.Metadata.ResourceVersion ||
			*updated.Spec.Replicas != count {
			return changes.ErrUnconfirmed
		}
		if index >= 0 {
			containers := updated.Spec.Template.Spec.Containers
			if index >= len(containers) || containers[index].Name != s.Container || containers[index].Image != s.Version {
				return changes.ErrUnconfirmed
			}
		}
		if s.Restart && (updated.Spec.Template.Metadata == nil || updated.Spec.Template.Metadata.Annotations[restartKey] != stamp) {
			return changes.ErrUnconfirmed
		}
		if updated.configuration() != view.Target {
			return changes.ErrUnconfirmed
		}
		accepted = updated.configuration()
		return nil
	}}, nil
}
