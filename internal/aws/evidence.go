package aws

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/policy"
)

// A requested name comes from the caller, so accept only what AWS allows in
// the names of these resources.
var requestedName = regexp.MustCompile(`^/?[A-Za-z0-9_][A-Za-z0-9_./-]{0,254}(:[0-9]+)?$`)

// RecordedNames lists the options and response fields of one read whose
// values enter history.
func RecordedNames(key string) []string {
	if key == SummaryKey {
		return []string{"cluster", "services.serviceName"}
	}
	return strings.Fields(names[key].options + " " + names[key].fields)
}

// requested returns the reviewed names in a request, for history.
func (s Scope) requested(key string, call commands.Call) []policy.Resource {
	cluster := "default"
	if v := call.Values("cluster"); len(v) == 1 {
		cluster = strings.TrimPrefix(v[0], s.ECSPrefix()+"cluster/")
	}
	var found []policy.Resource
	for _, option := range strings.Fields(names[key].options) {
		prefix := ""
		switch option {
		case "cluster", "clusters":
			prefix = s.ECSPrefix() + "cluster/"
		case "services":
			prefix = s.ECSPrefix() + "service/" + cluster + "/"
		case "tasks":
			prefix = s.ECSPrefix() + "task/" + cluster + "/"
		case "container-instances":
			prefix = s.ECSPrefix() + "container-instance/" + cluster + "/"
		case "task-definition":
			prefix = s.ECSPrefix() + "task-definition/"
		case "target-group-arn":
			prefix = "arn:aws:elasticloadbalancing:" + s.Region + ":" + s.Account + ":targetgroup/"
		}
		for _, v := range call.Values(option) {
			r := policy.Resource{Kind: option, Name: strings.TrimPrefix(v, prefix)}
			if requestedName.MatchString(r.Name) && r.Valid() {
				found = append(found, r)
			}
		}
	}
	return found
}

// Returned extracts the reviewed names from a response, for history. A value
// that does not look like a name is left out.
func (s Scope) Returned(key string, data []byte) []policy.Resource {
	fields := strings.Fields(names[key].fields)
	if key == SummaryKey {
		fields = RecordedNames(key)
	}
	var result map[string]any
	if len(fields) == 0 || json.Unmarshal(data, &result) != nil {
		return nil
	}
	var found []policy.Resource
	seen := map[policy.Resource]bool{}
	for _, path := range fields {
		visit(result, strings.Split(path, "."), func(value string) {
			if r, ok := s.returned(path, value); ok && !seen[r] {
				seen[r] = true
				found = append(found, r)
			}
		})
	}
	return found
}

func visit(v any, path []string, emit func(string)) {
	switch x := v.(type) {
	case []any:
		for _, item := range x {
			visit(item, path, emit)
		}
	case map[string]any:
		if len(path) > 0 {
			visit(x[path[0]], path[1:], emit)
		}
	case string:
		if len(path) == 0 {
			emit(x)
		}
	}
}

func (s Scope) returned(kind, value string) (policy.Resource, bool) {
	// Strip only the exact ARN prefix expected for this field. Never
	// reinterpret an unrelated service's ARN as a name of this kind.
	prefix := ""
	switch kind {
	case "clusterArns":
		prefix = s.ECSPrefix() + "cluster/"
	case "serviceArns":
		prefix = s.ECSPrefix() + "service/"
	case "taskArns", "tasks.taskArn":
		prefix = s.ECSPrefix() + "task/"
	case "containerInstanceArns", "containerInstances.containerInstanceArn":
		prefix = s.ECSPrefix() + "container-instance/"
	case "taskDefinitionArns":
		prefix = s.ECSPrefix() + "task-definition/"
	case "CertificateSummaryList.CertificateArn":
		prefix = "arn:aws:acm:" + s.Region + ":" + s.Account + ":certificate/"
	case "Topics.TopicArn":
		prefix = "arn:aws:sns:" + s.Region + ":" + s.Account + ":"
	case "QueueUrls":
		prefix = "https://sqs." + s.Region + ".amazonaws.com/" + s.Account + "/"
	}
	if prefix != "" {
		var ok bool
		value, ok = strings.CutPrefix(value, prefix)
		if !ok || (kind == "QueueUrls" || kind == "Topics.TopicArn") && strings.ContainsAny(value, "/:") {
			return policy.Resource{}, false
		}
	}
	r := policy.Resource{Kind: kind, Name: value}
	return r, r.Valid()
}
