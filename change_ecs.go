package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// Bind the service incarnation, primary deployment and configuration. Omit
// the constantly-changing event stream. No raw service responses go to disk.
type ecsState struct {
	ServiceArn, ClusterArn, ServiceName, Status, SchedulingStrategy, TaskDefinition string
	CreatedAt                                                                       json.RawMessage
	DesiredCount                                                                    *int
	RunningCount                                                                    *int `json:",omitempty"`
	PendingCount                                                                    *int `json:",omitempty"`
	DeploymentController                                                            struct{ Type string }
	DeploymentConfiguration, NetworkConfiguration, CapacityProviderStrategy         json.RawMessage
	Deployments                                                                     []struct {
		ID, Status, TaskDefinition, RolloutState string
	}
}

func (b broker) ecsPrefix() string {
	return "arn:aws:ecs:" + b.Region + ":" + b.Account + ":"
}

func (b broker) matchService(v ecsState, name string) bool {
	p := b.ecsPrefix()
	return v.ServiceName == name && v.ClusterArn == p+"cluster/"+b.Cluster &&
		(v.ServiceArn == p+"service/"+b.Cluster+"/"+name || v.ServiceArn == p+"service/"+name) &&
		v.DesiredCount != nil && *v.DesiredCount >= 0 && len(v.CreatedAt) > 0 && string(v.CreatedAt) != "null" &&
		v.Status == "ACTIVE" && v.SchedulingStrategy == "REPLICA" && v.DeploymentController.Type == "ECS"
}

type ecsTask struct {
	TaskDefinitionArn, Status, TaskRoleArn, ExecutionRoleArn string
	ContainerDefinitions                                     []struct{ Name, Image string }
	Fields                                                   map[string]string
}

// Show which task settings change without printing the values of environment
// variables, commands, secret references or logging options. Include the
// fingerprints in the plan's state check, never the source JSON.
func (d *ecsTask) fingerprintFields(raw []byte) error {
	var task map[string]json.RawMessage
	var containers []map[string]json.RawMessage
	if json.Unmarshal(raw, &task) != nil || json.Unmarshal(task["containerDefinitions"], &containers) != nil ||
		len(containers) != len(d.ContainerDefinitions) {
		return errChangeState
	}
	d.Fields = map[string]string{}
	for name, value := range task {
		switch name {
		case "taskDefinitionArn", "revision", "registeredBy", "registeredAt", "containerDefinitions":
			continue
		}
		if !simpleID.MatchString(name) {
			return errChangeState
		}
		d.Fields[name] = changeDigest(value)
	}
	for i, fields := range containers {
		for name, value := range fields {
			if name == "image" || name == "name" {
				continue
			}
			if !simpleID.MatchString(name) {
				return errChangeState
			}
			d.Fields[d.ContainerDefinitions[i].Name+"."+name] = changeDigest(value)
		}
	}
	return nil
}

func changedTaskFields(old, next ecsTask) []string {
	var changed []string
	for name, digest := range old.Fields {
		if next.Fields[name] != digest {
			changed = append(changed, name)
		}
	}
	for name := range next.Fields {
		if _, ok := old.Fields[name]; !ok {
			changed = append(changed, name)
		}
	}
	slices.Sort(changed)
	return changed
}

func (b broker) inspectTask(arn string) (ecsTask, error) {
	var r struct{ TaskDefinition json.RawMessage }
	if _, err := b.verifyIdentity(); err != nil {
		return ecsTask{}, err
	}
	data, err := b.call("ecs", "describe-task-definition", "--task-definition", arn)
	if err != nil || json.Unmarshal(data, &r) != nil {
		return ecsTask{}, errChangeState
	}
	var d ecsTask
	if json.Unmarshal(r.TaskDefinition, &d) != nil || d.TaskDefinitionArn != arn || d.Status != "ACTIVE" ||
		len(d.ContainerDefinitions) == 0 || len(d.ContainerDefinitions) > 10 || d.fingerprintFields(r.TaskDefinition) != nil {
		return ecsTask{}, errChangeState
	}
	seen := map[string]bool{}
	for _, c := range d.ContainerDefinitions {
		if !simpleID.MatchString(c.Name) || seen[c.Name] || imageParts(c.Image) == nil {
			return ecsTask{}, errChangeState
		}
		seen[c.Name] = true
	}
	return d, nil
}

func (v ecsState) configuration() string {
	v.Deployments = nil
	v.RunningCount, v.PendingCount = nil, nil
	return changeDigest(v)
}

func (v ecsState) primary() string {
	id := ""
	for _, d := range v.Deployments {
		if d.Status == "PRIMARY" {
			if id != "" || d.ID == "" || d.TaskDefinition != v.TaskDefinition {
				return ""
			}
			id = d.ID
		}
	}
	if id == "" {
		return ""
	}
	return changeDigest(id)
}

func (v ecsState) acceptance() string {
	return changeDigest([]string{v.configuration(), v.primary()})
}

func (v ecsState) readiness() workloadState {
	if v.primary() == "" || v.DesiredCount == nil {
		return checkUnknown
	}
	for _, d := range v.Deployments {
		if d.Status != "PRIMARY" {
			continue
		}
		switch d.RolloutState {
		case "FAILED":
			return rolloutFailed
		case "IN_PROGRESS":
			return progressing
		case "COMPLETED", "": // Some rolling services omit rolloutState.
		default:
			return checkUnknown
		}
	}
	if v.RunningCount == nil || v.PendingCount == nil || *v.RunningCount < 0 || *v.PendingCount < 0 {
		return checkUnknown
	}
	if len(v.Deployments) != 1 || *v.RunningCount != *v.DesiredCount || *v.PendingCount != 0 {
		return progressing
	}
	return ready
}

// An update can still be rolling out when a later step fails. Only permit
// the approved primary and, while it drains, the previous deployment.
func (v ecsState) canRestore(r restoration, taskPrefix string) bool {
	old := r.original
	redeploy := old.Spec.Restart || old.Spec.Version != ""
	primary := v.primary()
	if primary == "" || old.Primary == "" || (primary != old.Primary) != redeploy ||
		v.configuration() != old.Target || r.accepted != "" && v.acceptance() != r.accepted ||
		len(v.Deployments) > 2 {
		return false
	}
	for _, d := range v.Deployments {
		if d.Status != "PRIMARY" && (!redeploy || d.Status != "ACTIVE" || changeDigest(d.ID) != old.Primary || d.TaskDefinition != taskPrefix+old.Current) {
			return false
		}
	}
	return true
}

func (b broker) changeService(name string, restore *restoration) (ecsState, error) {
	var zero ecsState
	if _, err := b.verifyIdentity(); err != nil {
		return zero, err
	}
	raw, err := b.call("ecs", "describe-services", "--cluster", b.Cluster, "--services", name)
	var r struct {
		Services []ecsState
		Failures []json.RawMessage
	}
	if err != nil || json.Unmarshal(raw, &r) != nil || len(r.Failures) != 0 || len(r.Services) != 1 {
		return zero, errChangeState
	}
	v := r.Services[0]
	var config *struct{ Strategy string }
	if !b.matchService(v, name) || v.primary() == "" ||
		json.Unmarshal(v.DeploymentConfiguration, &config) != nil || config == nil || config.Strategy != "" && config.Strategy != "ROLLING" {
		return zero, errChangeState
	}
	if restore != nil && (!v.canRestore(*restore, b.ecsPrefix()+"task-definition/") || restore.requireFailure && v.readiness() != rolloutFailed) {
		return zero, errDrift
	}
	return v, nil
}

func (b broker) inspectECSChange(ctx context.Context, s changeSpec, authorized func() bool) (inspectedChange, error) {
	return b.prepareService(ctx, s, authorized, nil)
}

func (b broker) prepareService(ctx context.Context, s changeSpec, authorized func() bool, restore *restoration) (inspectedChange, error) {
	var zero inspectedChange
	if !s.valid() || s.Platform != "ecs" || b.RoleID == "" || !simpleID.MatchString(b.Cluster) {
		return zero, scopeError("ECS changes require a pinned role and one named cluster")
	}
	if ctx.Err() != nil || !authorized() {
		return zero, errDrift
	}
	v, err := b.changeService(s.Name, restore)
	if err != nil {
		return zero, err
	}
	prefix := b.ecsPrefix() + "task-definition/"
	current, ok := strings.CutPrefix(v.TaskDefinition, prefix)
	if !ok || !taskVersion.MatchString(current) {
		return zero, errChangeState
	}
	// Running counts and rollout progress are deliberately not preconditions.
	// Identity, primary deployment, configuration and requested scale are.
	view := changePreview{Spec: s, Before: *v.DesiredCount, Current: current, State: v.acceptance()}
	args := []string{"ecs", "update-service", "--cluster", v.ClusterArn, "--service", s.Name}
	count := view.Before
	if s.Count != nil {
		count = *s.Count
		if count == view.Before {
			return zero, errNoEffect
		}
		args = append(args, "--desired-count", strconv.Itoa(count))
	}
	task := v.TaskDefinition
	if s.Version != "" {
		family, _, _ := strings.Cut(current, ":")
		if !strings.HasPrefix(s.Version, family+":") {
			return zero, scopeError("Use the service's current task definition family")
		}
		if s.Version == current {
			return zero, errNoEffect
		}
		task = prefix + s.Version
		old, err := b.inspectTask(v.TaskDefinition)
		if err != nil {
			return zero, err
		}
		next, err := b.inspectTask(task)
		if err != nil {
			return zero, err
		}
		if old.TaskRoleArn != next.TaskRoleArn || old.ExecutionRoleArn != next.ExecutionRoleArn {
			return zero, scopeError("Task or execution role changes are outside this scope")
		}
		for _, c := range old.ContainerDefinitions {
			view.Details = append(view.Details, "Current task container "+c.Name+" = "+c.Image)
		}
		for _, c := range next.ContainerDefinitions {
			view.Details = append(view.Details, "New task container "+c.Name+" = "+c.Image)
		}
		if fields := changedTaskFields(old, next); len(fields) > 0 {
			view.Details = append(view.Details, "Other changed settings (values hidden) · "+strings.Join(fields, ", "))
		}
		view.State = changeDigest([]any{v.acceptance(), old, next})
		args = append(args, "--task-definition", task)
	}
	if s.Restart {
		args = append(args, "--force-new-deployment")
	}
	expected := v
	expected.DesiredCount, expected.TaskDefinition = &count, task
	view.Target, view.Primary = expected.configuration(), v.primary()
	var accepted string
	observe := func(ctx context.Context) workloadState {
		if ctx.Err() != nil || !authorized() || accepted == "" {
			return checkUnknown
		}
		live, err := b.changeService(s.Name, nil)
		if err != nil || !authorized() {
			return checkUnknown
		}
		// ECS can briefly return the previous service after UpdateService.
		if live.acceptance() == v.acceptance() {
			return progressing
		}
		if live.acceptance() != accepted {
			return checkDrift
		}
		return live.readiness()
	}
	return inspectedChange{preview: view, accepted: func() string { return accepted }, observe: observe, apply: func() error {
		if ctx.Err() != nil || !authorized() {
			return errDrift
		}
		// Looking up two task revisions can take several seconds. Refresh the
		// service after those calls to narrow the ECS check-to-write window.
		if s.Version != "" || restore != nil {
			latest, err := b.changeService(s.Name, restore)
			if err != nil {
				if errors.Is(err, errDrift) {
					return errDrift
				}
				return errChangeState
			}
			if latest.acceptance() != v.acceptance() {
				return errDrift
			}
		}
		if _, err := b.verifyIdentity(); err != nil {
			if errors.Is(err, errRoleChanged) {
				return errDrift
			}
			return errChangeState
		}
		if ctx.Err() != nil || !authorized() {
			return errDrift
		}
		out, err := b.call(args...)
		if errors.Is(err, errWriteRejected) {
			return errWriteRejected
		}
		var resp struct{ Service ecsState }
		if err != nil || json.Unmarshal(out, &resp) != nil {
			return errUnconfirmed
		}
		updated := resp.Service
		if !b.matchService(updated, s.Name) || updated.ServiceArn != v.ServiceArn || string(updated.CreatedAt) != string(v.CreatedAt) ||
			*updated.DesiredCount != count || updated.TaskDefinition != task {
			return errUnconfirmed
		}
		if updated.configuration() != view.Target || updated.primary() == "" || (updated.primary() != v.primary()) != (s.Restart || s.Version != "") {
			return errUnconfirmed
		}
		accepted = updated.acceptance()
		return nil
	}}, nil
}
