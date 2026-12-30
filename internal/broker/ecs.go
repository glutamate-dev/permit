package broker

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/glutamate-dev/permit/internal/aws/mask"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/request"
)

type serviceState struct {
	ServiceArn, ServiceName, ClusterArn string
	CreatedAt                           json.RawMessage
	TaskDefinition                      string
	DesiredCount                        *int
	Status                              string
}

func (i inspection) service(args []string) (prepared, error) {
	count, revision := option(args, "--desired-count"), option(args, "--task-definition")
	if count == "" && revision == "" {
		return prepared{}, nil
	}
	cluster, name := option(args, "--cluster"), option(args, "--service")
	load := func() (serviceState, error) {
		var s serviceState
		call := []string{"ecs", "describe-services", "--services", name}
		if cluster != "" {
			call = append(call, "--cluster="+cluster)
		}
		obj, err := i.read(call...)
		if err != nil {
			return s, err
		}
		var services []serviceState
		var failures []json.RawMessage
		if raw := obj["failures"]; raw != nil && (json.Unmarshal(raw, &failures) != nil || len(failures) != 0) {
			return s, errLookup
		}
		if json.Unmarshal(obj["services"], &services) != nil || len(services) != 1 {
			return s, errLookup
		}
		s = services[0]
		if s.ServiceArn == "" || s.ServiceName == "" || name != s.ServiceArn && name != s.ServiceName ||
			s.Status != "ACTIVE" || s.DesiredCount == nil || s.TaskDefinition == "" {
			return s, errLookup
		}
		if cluster != "" && s.ClusterArn != "" && cluster != s.ClusterArn && !strings.HasSuffix(s.ClusterArn, ":cluster/"+cluster) {
			return s, errLookup
		}
		return s, nil
	}
	before, err := load()
	if err != nil {
		return prepared{}, err
	}
	after := before
	location := cluster
	if location == "" {
		location = "default"
	}
	p := &request.Preview{Subject: "ECS service " + location + "/" + before.ServiceName, Before: fingerprint(before), Previous: previous(before)}
	undo := []string{"ecs", "update-service", "--service=" + before.ServiceArn}
	fields := 3
	if cluster != "" {
		undo = append(undo, "--cluster="+cluster)
		fields++
	}
	if count != "" {
		n, err := strconv.Atoi(count)
		if err != nil || n < 0 {
			return prepared{}, policy.UsageError("Use a nonnegative integer for --desired-count")
		}
		after.DesiredCount = &n
		p.Lines = append(p.Lines, fmt.Sprintf("~ desired count %d → %d", *before.DesiredCount, n))
		undo = append(undo, "--desired-count="+strconv.Itoa(*before.DesiredCount))
		fields++
	}
	if revision != "" {
		if revision == "@previous" {
			after.TaskDefinition = revision
			p.Lines = append(p.Lines, "~ task definition "+before.TaskDefinition+" → verified revision from the preceding edit-task step")
		} else {
			task, _, err := i.taskDefinition(revision)
			if err != nil {
				return prepared{}, err
			}
			after.TaskDefinition = task
			p.Lines = append(p.Lines, "~ task definition "+before.TaskDefinition+" → "+task)
		}
		undo = append(undo, "--task-definition="+before.TaskDefinition)
		fields++
	}
	if len(args) != fields {
		if revision == "@previous" {
			return prepared{}, policy.UsageError("With @previous use only --cluster, --service, --task-definition and optionally --desired-count")
		}
		return prepared{}, nil // other flags can have effects we cannot undo
	}
	p.After = fingerprint(after)
	if p.After != p.Before {
		p.Undo = undo
	}
	if revision == "@previous" {
		after.TaskDefinition = i.revision
	}
	expected := fingerprint(after)
	return prepared{preview: p, resolved: expected, confirm: func([]byte) (bool, error) {
		seen, err := load()
		return fingerprint(seen) == expected, err
	}}, nil
}

// taskDefinition returns only fields accepted by RegisterTaskDefinition. A
// new, unfamiliar setting must not silently disappear in a copy.
func (i inspection) taskDefinition(source string) (string, map[string]any, error) {
	obj, err := i.read("ecs", "describe-task-definition", "--task-definition="+source, "--include", "TAGS")
	if err != nil {
		return "", nil, err
	}
	var task map[string]any
	dec := json.NewDecoder(bytes.NewReader(obj["taskDefinition"]))
	dec.UseNumber()
	if dec.Decode(&task) != nil || task["status"] != "ACTIVE" {
		return "", nil, errLookup
	}
	arn, _ := task["taskDefinitionArn"].(string)
	family, _ := task["family"].(string)
	revision, _ := task["revision"].(json.Number)
	name := family + ":" + revision.String()
	if family == "" || revision == "" || !strings.HasSuffix(arn, ":ecs:"+i.region+":"+i.profile.Account+":task-definition/"+name) ||
		source != arn && source != family && source != name {
		return "", nil, errLookup
	}
	for key := range task {
		switch key {
		case "taskDefinitionArn", "revision", "status", "requiresAttributes", "compatibilities", "registeredAt", "registeredBy", "deregisteredAt":
			delete(task, key)
		case "family", "taskRoleArn", "executionRoleArn", "networkMode", "containerDefinitions", "volumes", "placementConstraints",
			"requiresCompatibilities", "cpu", "memory", "pidMode", "ipcMode", "proxyConfiguration", "inferenceAccelerators",
			"ephemeralStorage", "runtimePlatform", "enableFaultInjection", "trustedExecutionConfiguration":
		default:
			return "", nil, errors.New("Permit cannot copy an unfamiliar task definition setting. Use the original configuration")
		}
	}
	var tags []map[string]string
	if raw := obj["tags"]; raw != nil {
		if json.Unmarshal(raw, &tags) != nil {
			return "", nil, errLookup
		}
		if len(tags) > 0 {
			slices.SortFunc(tags, func(a, b map[string]string) int { return strings.Compare(a["key"], b["key"]) })
			task["tags"] = tags
		}
	}
	return arn, task, nil
}

func (i inspection) editTask(edit request.TaskEdit) (prepared, error) {
	arn, task, err := i.taskDefinition(edit.Source)
	if err != nil {
		return prepared{}, err
	}
	p := &request.Preview{Subject: "new ECS task revision from " + arn, Before: fingerprint([]any{arn, task})}
	var container map[string]any
	containers, _ := task["containerDefinitions"].([]any)
	for _, entry := range containers {
		c, ok := entry.(map[string]any)
		if !ok {
			return prepared{}, errLookup
		}
		if c["name"] == edit.Container {
			if container != nil {
				return prepared{}, errLookup
			}
			container = c
		}
	}
	if container == nil {
		return prepared{}, policy.UsageError("No matching container. Check the names with aws ecs describe-task-definition")
	}
	if edit.Variable == "" {
		before, ok := container["image"].(string)
		if !ok || before == "" {
			return prepared{}, errLookup
		}
		container["image"] = edit.Value
		p.Lines = []string{"~ " + edit.Container + " image " + mask.String(before) + " → " + edit.Value}
	} else {
		env, ok := container["environment"].([]any)
		if !ok && container["environment"] != nil {
			return prepared{}, errLookup
		}
		for _, secret := range entries(container["secrets"]) {
			if secret["name"] == edit.Variable {
				return prepared{}, policy.UsageError("This name already refers to a secret. Keep its reference and choose a different variable")
			}
		}
		changed := false
		for _, pair := range env {
			value, ok := pair.(map[string]any)
			if !ok {
				return prepared{}, errLookup
			}
			if value["name"] == edit.Variable {
				if changed {
					return prepared{}, policy.UsageError("That variable occurs more than once. Fix the source definition first")
				}
				value["value"], changed = edit.Value, true
			}
		}
		mark := "~"
		if !changed {
			mark = "+"
			container["environment"] = append(env, map[string]any{"name": edit.Variable, "value": edit.Value})
		}
		p.Lines = []string{mark + " " + edit.Container + " environment " + edit.Variable + " → " + strconv.Quote(edit.Value)}
	}
	p.Lines = append(p.Lines, "This step registers a revision and copies the other settings, including hidden values.")
	p.After = fingerprint(task)
	body, err := json.Marshal(task)
	if err != nil {
		return prepared{}, errLookup
	}
	return prepared{preview: p, task: body, confirm: func(data []byte) (bool, error) {
		created := registeredARN(data)
		prefix := arn[:strings.LastIndex(arn, ":")+1]
		previous, err1 := strconv.Atoi(strings.TrimPrefix(arn, prefix))
		next, err2 := strconv.Atoi(strings.TrimPrefix(created, prefix))
		if !strings.HasPrefix(created, prefix) || err1 != nil || err2 != nil || next <= previous {
			return false, errLookup
		}
		_, current, err := i.taskDefinition(created)
		return fingerprint(current) == p.After, err
	}}, nil
}

func entries(value any) []map[string]any {
	var result []map[string]any
	items, _ := value.([]any)
	for _, v := range items {
		if item, ok := v.(map[string]any); ok {
			result = append(result, item)
		}
	}
	return result
}

// The definition returned by AWS includes all the copied values. Only the
// identifier of the new revision belongs in the receipt.
func registeredARN(data []byte) string {
	var out struct {
		TaskDefinition struct{ TaskDefinitionArn string }
	}
	if json.Unmarshal(data, &out) != nil {
		return ""
	}
	return out.TaskDefinition.TaskDefinitionArn
}
