package main

import (
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var kubeLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

func kubeName(s string) bool {
	if len(s) > 253 {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if !kubeLabel.MatchString(part) {
			return false
		}
	}
	return true
}

type kubeResource struct{ version, kind, plural string }

var kubeResources = []kubeResource{
	{"v1", "Pod", "pods"},
	{"apps/v1", "Deployment", "deployments"},
	{"apps/v1", "ReplicaSet", "replicasets"},
	{"apps/v1", "DaemonSet", "daemonsets"},
	{"apps/v1", "StatefulSet", "statefulsets"},
	{"batch/v1", "Job", "jobs"},
	{"batch/v1", "CronJob", "cronjobs"},
}
var kubeAliases = map[string]string{"po": "pods", "deploy": "deployments", "rs": "replicasets", "ds": "daemonsets", "sts": "statefulsets", "cj": "cronjobs"}

type kubeRequest struct {
	kubeResource
	namespace, name, path string
	tail                  int
}

var errKubePolicy = policyError("Outside Kubernetes policy. Run kubectl help")
var errKubeUsage = usageError("Check the resource, name and options with kubectl help")

const logBytes = 16 << 10

// Keep the verb, when known, for history even if a later option is denied.
func kubeArgs(args []string) ([]string, map[string]string, error) {
	var words []string
	opts := map[string]string{}
	for i := 1; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			words = append(words, a)
			continue
		}
		key, v, inline := strings.Cut(a, "=")
		switch key {
		case "-n":
			key = "--namespace"
		case "-c":
			key = "--container"
		case "-o":
			key = "--output"
		case "-p":
			key = "--previous"
		case "--namespace", "--container", "--output", "--previous", "--since", "--tail":
		default:
			return words, nil, errKubePolicy
		}
		if _, ok := opts[key]; ok {
			return words, nil, errKubeUsage
		}
		if !inline {
			if key == "--previous" {
				v = "true"
			} else {
				i++
				if i >= len(args) {
					return words, nil, errKubeUsage
				}
				v = args[i]
			}
		}
		if v == "" || strings.HasPrefix(v, "-") {
			return words, nil, errKubeUsage
		}
		opts[key] = v
	}
	return words, opts, nil
}

func (g kubeGrant) parse(args []string) (kubeRequest, error) {
	var r kubeRequest
	if len(args) < 2 || len(args) > 18 || args[0] != "kubectl" || !kubeLabel.MatchString(g.Namespace) {
		return r, errKubePolicy
	}
	if slices.Equal(args, []string{"kubectl", "scope"}) {
		return r, nil
	}
	// Parse again on the host. No option or resource path is forwarded.
	words, opts, err := kubeArgs(args)
	if err != nil {
		return r, err
	}
	if len(words) < 2 || len(words) > 3 {
		return r, errKubeUsage
	}
	if ns := opts["--namespace"]; ns != "" && ns != g.Namespace {
		return r, scopeError("Namespace outside this grant")
	}
	delete(opts, "--namespace")
	r.namespace = g.Namespace
	verb := words[0]
	resource, name, joined := strings.Cut(words[1], "/")
	if joined && (name == "" || len(words) != 2) {
		return r, errKubeUsage
	}
	if verb == "logs" && !joined {
		if len(words) != 2 {
			return r, errKubeUsage
		}
		resource, name = "pods", resource
	} else if len(words) == 3 {
		name = words[2]
	}
	if resource == "" || (joined || len(words) == 3 || verb != "get") && !kubeName(name) {
		return r, errKubeUsage
	}
	if alias, ok := kubeAliases[resource]; ok {
		resource = alias
	}
	for _, res := range kubeResources {
		if resource == res.plural || resource == strings.ToLower(res.kind) {
			r.kubeResource = res
			break
		}
	}
	if r.kind == "" {
		return r, errKubePolicy
	}
	prefix := "/apis/"
	if r.version == "v1" {
		prefix = "/api/"
	}
	r.path = prefix + r.version + "/namespaces/" + g.Namespace + "/" + r.plural
	r.name = name
	if name != "" {
		r.path += "/" + name
	}
	switch verb {
	case "get", "describe":
		if v := opts["--output"]; v != "" && v != "json" {
			return r, errKubePolicy
		}
		delete(opts, "--output")
		if len(opts) > 0 {
			return r, errKubePolicy
		}
		if name == "" {
			r.path += "?limit=100"
		}
	case "logs":
		if !g.Logs {
			return r, scopeError("Container logs were not granted")
		}
		if r.kind != "Pod" || name == "" || opts["--output"] != "" {
			return r, errKubePolicy
		}
		r.tail = 50
		since := 15 * time.Minute
		if v := opts["--tail"]; v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 100 {
				return r, errKubeUsage
			}
			r.tail = n
		}
		if v := opts["--since"]; v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d < time.Second || d > time.Hour || d%time.Second != 0 {
				return r, errKubeUsage
			}
			since = d
		}
		q := url.Values{"sinceSeconds": {strconv.Itoa(int(since / time.Second))}, "tailLines": {strconv.Itoa(r.tail)}, "limitBytes": {strconv.Itoa(logBytes)}}
		if v := opts["--container"]; v != "" {
			if !kubeLabel.MatchString(v) {
				return r, errKubeUsage
			}
			q.Set("container", v)
		}
		if v := opts["--previous"]; v != "" {
			if v != "true" {
				return r, errKubeUsage
			}
			q.Set("previous", "true")
		}
		r.path += "/log?" + q.Encode()
	default:
		return r, errKubePolicy
	}
	return r, nil
}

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
	if !o.Controller || !kubeName(o.Name) {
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

func (r kubeRequest) filter(o *kubeObject) bool {
	if o.Kind != r.kind || o.APIVersion != r.version || o.Metadata.Namespace != r.namespace || !kubeName(o.Metadata.Name) ||
		r.name != "" && o.Metadata.Name != r.name || !slices.Contains([]string{"", "Pending", "Running", "Succeeded", "Failed", "Unknown"}, o.Status.Phase) {
		return false
	}
	o.Metadata.Owners = slices.DeleteFunc(o.Metadata.Owners, func(owner kubeOwner) bool { return !owner.workload() })
	for _, c := range slices.Concat(o.Spec.Containers, o.Spec.InitContainers) {
		if !kubeLabel.MatchString(c.Name) {
			return false
		}
	}
	for _, c := range slices.Concat(o.Status.ContainerStatuses, o.Status.InitContainerStatuses) {
		if !kubeLabel.MatchString(c.Name) {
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

func (r kubeRequest) project(data []byte) ([]byte, error) {
	if r.tail > 0 {
		truncated := len(data) >= logBytes
		if len(data) > logBytes {
			data = data[len(data)-logBytes:]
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
		if len(lines) >= r.tail {
			lines = lines[len(lines)-r.tail:]
			truncated = true
		}
		return json.Marshal(map[string]any{"lines": lines, "_permitTruncated": truncated})
	}
	if r.name != "" {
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
	items := make([]kubeObject, min(len(list.Items), 100))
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
	return json.Marshal(map[string]any{"apiVersion": r.version, "kind": list.Kind, "items": items, "_permitTruncated": list.Metadata.Continue != "" || len(list.Items) > 100})
}
