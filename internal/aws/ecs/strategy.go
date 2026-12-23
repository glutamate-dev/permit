// Package ecs checks service rollouts and recovery with host-injected operations.
package ecs

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/policy"
)

// Target exposes only the operations this strategy can use. The broker
// constructs all provider arguments and owns credential checks.
type Target struct {
	aws.Scope
	VerifyIdentity func() (aws.Role, error)
	Describe       func(string) ([]byte, error)
	Task           func(string) ([]byte, error)
	Update         func(Update) ([]byte, error)
}

type Update struct {
	Cluster, Service, Task string
	Count                  *int
	Restart                bool
}

// Bind the service incarnation, primary deployment and configuration. Omit
// the constantly-changing event stream. No raw service responses go to disk.
type State struct {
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

func (b Target) matchService(v State, name string) bool {
	p := b.ECSPrefix()
	return v.ServiceName == name && v.ClusterArn == p+"cluster/"+b.Cluster &&
		(v.ServiceArn == p+"service/"+b.Cluster+"/"+name || v.ServiceArn == p+"service/"+name) &&
		v.DesiredCount != nil && *v.DesiredCount >= 0 && len(v.CreatedAt) > 0 && string(v.CreatedAt) != "null" &&
		v.Status == "ACTIVE" && v.SchedulingStrategy == "REPLICA" && v.DeploymentController.Type == "ECS"
}

type taskDefinition struct {
	TaskDefinitionArn, Status, TaskRoleArn, ExecutionRoleArn string
	ContainerDefinitions                                     []struct{ Name, Image string }
	Fields                                                   map[string]string
}

// Show which task settings change without printing the values of environment
// variables, commands, secret references or logging options. Include the
// fingerprints in the plan's state check, never the source JSON.
func (d *taskDefinition) fingerprintFields(raw []byte) error {
	var task map[string]json.RawMessage
	var containers []map[string]json.RawMessage
	if json.Unmarshal(raw, &task) != nil || json.Unmarshal(task["containerDefinitions"], &containers) != nil ||
		len(containers) != len(d.ContainerDefinitions) {
		return changes.ErrChangeState
	}
	d.Fields = map[string]string{}
	for name, value := range task {
		switch name {
		case "taskDefinitionArn", "revision", "registeredBy", "registeredAt", "containerDefinitions":
			continue
		}
		if !aws.SimpleID.MatchString(name) {
			return changes.ErrChangeState
		}
		d.Fields[name] = changes.Digest(value)
	}
	for i, fields := range containers {
		for name, value := range fields {
			if name == "image" || name == "name" {
				continue
			}
			if !aws.SimpleID.MatchString(name) {
				return changes.ErrChangeState
			}
			d.Fields[d.ContainerDefinitions[i].Name+"."+name] = changes.Digest(value)
		}
	}
	return nil
}

func changedTaskFields(old, next taskDefinition) []string {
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

func (b Target) inspectTask(arn string) (taskDefinition, error) {
	var r struct{ TaskDefinition json.RawMessage }
	if _, err := b.VerifyIdentity(); err != nil {
		return taskDefinition{}, err
	}
	data, err := b.Task(arn)
	if err != nil || json.Unmarshal(data, &r) != nil {
		return taskDefinition{}, changes.ErrChangeState
	}
	var d taskDefinition
	if json.Unmarshal(r.TaskDefinition, &d) != nil || d.TaskDefinitionArn != arn || d.Status != "ACTIVE" ||
		len(d.ContainerDefinitions) == 0 || len(d.ContainerDefinitions) > 10 || d.fingerprintFields(r.TaskDefinition) != nil {
		return taskDefinition{}, changes.ErrChangeState
	}
	seen := map[string]bool{}
	for _, c := range d.ContainerDefinitions {
		if !aws.SimpleID.MatchString(c.Name) || seen[c.Name] || changes.ImageParts(c.Image) == nil {
			return taskDefinition{}, changes.ErrChangeState
		}
		seen[c.Name] = true
	}
	return d, nil
}

func (v State) configuration() string {
	v.Deployments = nil
	v.RunningCount, v.PendingCount = nil, nil
	return changes.Digest(v)
}

func (v State) primary() string {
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
	return changes.Digest(id)
}

func (v State) acceptance() string {
	return changes.Digest([]string{v.configuration(), v.primary()})
}

func (v State) readiness() changes.WorkloadState {
	if v.primary() == "" || v.DesiredCount == nil {
		return changes.CheckUnknown
	}
	for _, d := range v.Deployments {
		if d.Status != "PRIMARY" {
			continue
		}
		switch d.RolloutState {
		case "FAILED":
			return changes.RolloutFailed
		case "IN_PROGRESS":
			return changes.Progressing
		case "COMPLETED", "": // Some rolling services omit rolloutState.
		default:
			return changes.CheckUnknown
		}
	}
	if v.RunningCount == nil || v.PendingCount == nil || *v.RunningCount < 0 || *v.PendingCount < 0 {
		return changes.CheckUnknown
	}
	if len(v.Deployments) != 1 || *v.RunningCount != *v.DesiredCount || *v.PendingCount != 0 {
		return changes.Progressing
	}
	return changes.Ready
}

// An update can still be rolling out when a later step fails. Only permit
// the approved primary and, while it drains, the previous deployment.
func (v State) canRestore(r changes.Restoration, taskPrefix string) bool {
	old := r.Original
	redeploy := old.Spec.Restart || old.Spec.Version != ""
	primary := v.primary()
	if primary == "" || old.Primary == "" || (primary != old.Primary) != redeploy ||
		v.configuration() != old.Target || r.Accepted != "" && v.acceptance() != r.Accepted ||
		len(v.Deployments) > 2 {
		return false
	}
	for _, d := range v.Deployments {
		if d.Status != "PRIMARY" && (!redeploy || d.Status != "ACTIVE" || changes.Digest(d.ID) != old.Primary || d.TaskDefinition != taskPrefix+old.Current) {
			return false
		}
	}
	return true
}

func (b Target) Service(name string, restore *changes.Restoration) (State, error) {
	var zero State
	if _, err := b.VerifyIdentity(); err != nil {
		return zero, err
	}
	raw, err := b.Describe(name)
	var r struct {
		Services []State
		Failures []json.RawMessage
	}
	if err != nil || json.Unmarshal(raw, &r) != nil || len(r.Failures) != 0 || len(r.Services) != 1 {
		return zero, changes.ErrChangeState
	}
	v := r.Services[0]
	var config *struct{ Strategy string }
	if !b.matchService(v, name) || v.primary() == "" ||
		json.Unmarshal(v.DeploymentConfiguration, &config) != nil || config == nil || config.Strategy != "" && config.Strategy != "ROLLING" {
		return zero, changes.ErrChangeState
	}
	if restore != nil && (!v.canRestore(*restore, b.ECSPrefix()+"task-definition/") || restore.RequireFailure && v.readiness() != changes.RolloutFailed) {
		return zero, changes.ErrDrift
	}
	return v, nil
}

func (b Target) Inspect(ctx context.Context, s changes.Spec, authorized func() bool) (changes.Prepared, error) {
	return b.Prepare(ctx, s, authorized, nil)
}

func (b Target) Prepare(ctx context.Context, s changes.Spec, authorized func() bool, restore *changes.Restoration) (changes.Prepared, error) {
	var zero changes.Prepared
	if !s.Valid() || s.Platform != "ecs" || !b.CanPropose() {
		return zero, policy.ScopeError("ECS changes require a pinned role and one named cluster")
	}
	if ctx.Err() != nil || !authorized() {
		return zero, changes.ErrDrift
	}
	v, err := b.Service(s.Name, restore)
	if err != nil {
		return zero, err
	}
	prefix := b.ECSPrefix() + "task-definition/"
	current, ok := strings.CutPrefix(v.TaskDefinition, prefix)
	if !ok || !changes.TaskVersion.MatchString(current) {
		return zero, changes.ErrChangeState
	}
	// Running counts and rollout progress are deliberately not preconditions.
	// Identity, primary deployment, configuration and requested scale are.
	view := changes.Preview{Spec: s, Before: *v.DesiredCount, Current: current, State: v.acceptance()}
	update := Update{Cluster: v.ClusterArn, Service: s.Name, Restart: s.Restart}
	count := view.Before
	if s.Count != nil {
		count = *s.Count
		if count == view.Before {
			return zero, changes.ErrNoEffect
		}
		update.Count = &count
	}
	task := v.TaskDefinition
	if s.Version != "" {
		family, _, _ := strings.Cut(current, ":")
		if !strings.HasPrefix(s.Version, family+":") {
			return zero, policy.ScopeError("Use the service's current task definition family")
		}
		if s.Version == current {
			return zero, changes.ErrNoEffect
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
			return zero, policy.ScopeError("Task or execution role changes are outside this scope")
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
		view.State = changes.Digest([]any{v.acceptance(), old, next})
		update.Task = task
	}

	expected := v
	expected.DesiredCount, expected.TaskDefinition = &count, task
	view.Target, view.Primary = expected.configuration(), v.primary()
	var accepted string
	observe := func(ctx context.Context) changes.WorkloadState {
		if ctx.Err() != nil || !authorized() || accepted == "" {
			return changes.CheckUnknown
		}
		live, err := b.Service(s.Name, nil)
		if err != nil || !authorized() {
			return changes.CheckUnknown
		}
		// ECS can briefly return the previous service after UpdateService.
		if live.acceptance() == v.acceptance() {
			return changes.Progressing
		}
		if live.acceptance() != accepted {
			return changes.CheckDrift
		}
		return live.readiness()
	}
	return changes.Prepared{Preview: view, Accepted: func() string { return accepted }, Observe: observe, Apply: func() error {
		if ctx.Err() != nil || !authorized() {
			return changes.ErrDrift
		}
		// Looking up two task revisions can take several seconds. Refresh the
		// service after those calls to narrow the ECS check-to-write window.
		if s.Version != "" || restore != nil {
			latest, err := b.Service(s.Name, restore)
			if err != nil {
				if errors.Is(err, changes.ErrDrift) {
					return changes.ErrDrift
				}
				return changes.ErrChangeState
			}
			if latest.acceptance() != v.acceptance() {
				return changes.ErrDrift
			}
		}
		if _, err := b.VerifyIdentity(); err != nil {
			if errors.Is(err, changes.ErrDrift) {
				return changes.ErrDrift
			}
			return changes.ErrChangeState
		}
		if ctx.Err() != nil || !authorized() {
			return changes.ErrDrift
		}
		out, err := b.Update(update)
		if errors.Is(err, changes.ErrWriteRejected) {
			return changes.ErrWriteRejected
		}
		var resp struct{ Service State }
		if err != nil || json.Unmarshal(out, &resp) != nil {
			return changes.ErrUnconfirmed
		}
		updated := resp.Service
		if !b.matchService(updated, s.Name) || updated.ServiceArn != v.ServiceArn || string(updated.CreatedAt) != string(v.CreatedAt) ||
			*updated.DesiredCount != count || updated.TaskDefinition != task {
			return changes.ErrUnconfirmed
		}
		if updated.configuration() != view.Target || updated.primary() == "" || (updated.primary() != v.primary()) != (s.Restart || s.Version != "") {
			return changes.ErrUnconfirmed
		}
		accepted = updated.acceptance()
		return nil
	}}, nil
}
