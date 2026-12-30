package aws

import (
	"encoding/json"
	"strings"

	"github.com/glutamate-dev/permit/internal/policy"
)

// Read is built only by Compile. Only the canonical arguments may be
// dispatched. Presentation options and rejected input are never retained.
type Read struct {
	Operation Operation
	Command   []string
	Requested []policy.Resource
	// Wide marks a catalogued read whose full response must pass Masked.
	Wide  bool
	Masks []string
}

func (s Scope) Compile(args []string, source string) (Read, policy.Decision) {
	if call, handled, err := s.catalogued(args); handled {
		action := "unknown"
		if len(strings.Fields(call.Name)) == 2 {
			action = call.Name
		} else if i := OperationIndex(args); KnownAction(args[i] + " " + args[i+1]) {
			action = args[i] + " " + args[i+1]
		}
		d := policy.Decide(readsRef(), action, ReadsID, "Catalogued read. Recognized secrets are masked, others may remain", err)
		scope := s.PreviewScope(source)
		d.Scope = &scope
		if err != nil {
			return Read{}, d
		}
		return Read{Command: call.Args(), Wide: true, Masks: call.Masks}, d
	}
	cmd, condition, err := s.Evaluate(args)
	action := "unknown"
	if i := OperationIndex(args); i >= 0 && i+2 <= len(args) {
		key := args[i] + " " + args[i+1]
		if KnownAction(key) {
			action = key
		}
	}
	reason := "Catalog read matches the permitted options and scope"
	if len(cmd) >= 4 && cmd[2] == "--cluster" && cmd[3] == "default" {
		reason += ". The target is the default ECS cluster"
	}
	ref := policy.Builtin(condition, 1)
	op, known := Lookup(action)
	if known {
		ref = op.Ref()
		if err == nil {
			condition = "aws.catalog"
		}
	}
	d := policy.Decide(ref, action, condition, reason, err)
	scope := s.PreviewScope(source)
	d.Scope = &scope
	if err != nil {
		return Read{}, d
	}
	r := Read{Operation: op, Command: cmd}
	var kind string
	for _, arg := range cmd[2:] {
		if key, ok := strings.CutPrefix(arg, "--"); ok {
			kind = ""
			for _, o := range op.Options {
				if o.Name == key && o.Resource {
					kind = key
				}
			}
		} else if kind != "" {
			if name, ok := s.resource(kind, arg); ok {
				r.Requested = append(r.Requested, name)
			}
		}
	}
	return r, d
}

// Extract only declared identifier fields from the projected response.
// Credentials, descriptions, tags and free text have no fallback path.
func (s Scope) Returned(op Operation, projected []byte) []policy.Resource {
	var result map[string]any
	if len(op.Names) == 0 || json.Unmarshal(projected, &result) != nil {
		return nil
	}
	var names []policy.Resource
	seen := map[policy.Resource]bool{}
	for _, path := range op.Names {
		visit(result, strings.Split(path, "."), func(value string) {
			if r, ok := s.resource(path, value); ok && !seen[r] {
				seen[r] = true
				names = append(names, r)
			}
		})
	}
	return names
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

func (s Scope) resource(kind, value string) (policy.Resource, bool) {
	// Strip only the exact ARN prefix authorized for this field. Never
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
	case "target-group-arn":
		prefix = "arn:aws:elasticloadbalancing:" + s.Region + ":" + s.Account + ":targetgroup/"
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
