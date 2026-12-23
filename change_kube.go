package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"
)

const restartKey = "kubectl.kubernetes.io/restartedAt"

// These fields never pass through the workload read projection.
type deploymentState struct {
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
}

func (d deploymentState) matches(namespace, name string) bool {
	m := d.Metadata
	return d.Kind == "Deployment" && d.APIVersion == "apps/v1" && m.Namespace == namespace && m.Name == name &&
		m.DeletionTimestamp == nil && m.UID != "" && len(m.UID) <= 128 && m.ResourceVersion != "" && len(m.ResourceVersion) <= 128 &&
		d.Spec.Replicas != nil && *d.Spec.Replicas >= 0 && len(d.Spec.Template.Spec.Containers) > 0
}

type patchOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

func (k *kubeSession) inspectChange(ctx context.Context, s changeSpec, created time.Time) (inspectedChange, error) {
	return k.prepareDeployment(ctx, s, created, nil)
}

// Status updates can advance resourceVersion without changing the Deployment.
// Check the UID, generation and expected spec, then test the latest version
// atomically in the restoring patch. With no generation, require the exact
// resourceVersion returned by the original write.
func (d deploymentState) configuration() string {
	d.Metadata.ResourceVersion = ""
	return changeDigest(d)
}

func (d deploymentState) acceptance() string {
	if d.Metadata.Generation > 0 {
		return d.configuration()
	}
	return changeDigest(d)
}

func (d deploymentState) expected(s changeSpec, index int, stamp string) string {
	if d.Metadata.Generation > 0 {
		d.Metadata.Generation++
	}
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

func (k *kubeSession) prepareDeployment(ctx context.Context, s changeSpec, created time.Time, restore *restoration) (inspectedChange, error) {
	var zero inspectedChange
	if !s.valid() || s.Platform != "kube" || !k.current() {
		return zero, errDrift
	}
	ns := k.grant.Namespace
	raw, err := k.read(ctx, "/apis/apps/v1/namespaces/"+ns+"/deployments/"+s.Name)
	if err != nil {
		return zero, err
	}
	var d deploymentState
	if json.Unmarshal(raw, &d) != nil || !d.matches(ns, s.Name) || d.Spec.Paused && (s.Restart || s.Version != "") {
		return zero, errChangeState
	}
	if restore != nil && (d.configuration() != restore.original.Target ||
		restore.accepted != "" && d.acceptance() != restore.accepted ||
		restore.accepted == "" && d.Metadata.Generation <= 0) {
		return zero, errDrift
	}
	// The API server must check both identity and version as part of the
	// same JSON patch that changes the deployment.
	ops := []patchOperation{
		{"test", "/metadata/uid", d.Metadata.UID},
		{"test", "/metadata/resourceVersion", d.Metadata.ResourceVersion},
	}
	view := changePreview{Spec: s, Before: *d.Spec.Replicas, State: changeDigest(d)}
	if s.Restart || s.Version != "" {
		switch d.Spec.Strategy.Type {
		case "Recreate":
			view.Details = append(view.Details, "WARNING · Recreate stops old pods before starting replacements.")
		case "", "RollingUpdate":
		default:
			return zero, errChangeState
		}
	}
	if s.Restart || s.Version != "" || s.Count != nil && *s.Count > view.Before {
		for _, c := range d.Spec.Template.Spec.Containers {
			if c.Name == s.Container && s.Version != "" {
				continue
			}
			if !kubeLabel.MatchString(c.Name) || imageParts(c.Image) == nil {
				view.Details = append(view.Details, "WARNING · Check an unrecognized image reference on the host.")
				continue
			}
			view.Details = append(view.Details, "Current container "+c.Name+" = "+c.Image)
		}
	}
	count := view.Before
	if s.Count != nil {
		count = *s.Count
		if count == view.Before {
			return zero, errNoEffect
		}
		ops = append(ops, patchOperation{"replace", "/spec/replicas", count})
	}
	index := -1
	if s.Version != "" {
		for i, c := range d.Spec.Template.Spec.Containers {
			if c.Name != s.Container {
				continue
			}
			if index != -1 {
				return zero, errChangeState
			}
			index = i
			view.Current = c.Image
		}
		old := imageParts(view.Current)
		if index < 0 || old == nil || old[1] != imageParts(s.Version)[1] {
			return zero, scopeError("Use an existing container and its current image repository")
		}
		if view.Current == s.Version {
			return zero, errNoEffect
		}
		ops = append(ops, patchOperation{"replace", fmt.Sprintf("/spec/template/spec/containers/%d/image", index), s.Version})
	}
	stamp := created.UTC().Format(time.RFC3339Nano)
	if s.Restart {
		meta := d.Spec.Template.Metadata
		path := "/spec/template/metadata/annotations"
		annotation := map[string]string{restartKey: stamp}
		switch {
		case meta == nil:
			ops = append(ops, patchOperation{"add", "/spec/template/metadata", map[string]any{"annotations": annotation}})
		case meta.Annotations == nil:
			ops = append(ops, patchOperation{"add", path, annotation})
		case meta.Annotations[restartKey] == stamp:
			return zero, errNoEffect
		default:
			ops = append(ops, patchOperation{"add", path + "/kubectl.kubernetes.io~1restartedAt", stamp})
		}
		view.Details = append(view.Details, "Pod template restart marker "+stamp)
	}
	patch, err := json.Marshal(ops)
	if err != nil {
		return zero, errChangeState
	}
	view.Target = d.expected(s, index, stamp)
	var accepted string
	return inspectedChange{preview: view, accepted: func() string { return accepted }, apply: func() error {
		if ctx.Err() != nil || !k.current() || k.patch == nil {
			return errDrift
		}
		writeCtx, cancel := context.WithDeadline(ctx, created.Add(changeLifetime))
		defer cancel()
		out, err := k.patch(writeCtx, s.Name, patch)
		if err != nil {
			return err
		}
		var updated deploymentState
		if json.Unmarshal(out, &updated) != nil || !updated.matches(ns, s.Name) ||
			updated.Metadata.UID != d.Metadata.UID || updated.Metadata.ResourceVersion == d.Metadata.ResourceVersion ||
			*updated.Spec.Replicas != count {
			return errUnconfirmed
		}
		if index >= 0 {
			containers := updated.Spec.Template.Spec.Containers
			if index >= len(containers) || containers[index].Name != s.Container || containers[index].Image != s.Version {
				return errUnconfirmed
			}
		}
		if s.Restart && (updated.Spec.Template.Metadata == nil || updated.Spec.Template.Metadata.Annotations[restartKey] != stamp) {
			return errUnconfirmed
		}
		if updated.configuration() != view.Target {
			return errUnconfirmed
		}
		accepted = updated.acceptance()
		return nil
	}}, nil
}
