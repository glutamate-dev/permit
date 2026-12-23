package aws

import (
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/policy"
)

func ChangeRead(key string) bool {
	return key == "ecs list-services" || key == "ecs describe-services" || key == SummaryKey
}

// Only catalog names and these common blocks can enter history. Never use
// caller-supplied strings as action labels, even if they look like AWS names.
func KnownAction(key string) bool {
	if _, ok := operations[key]; ok {
		return true
	}
	switch key {
	case SummaryKey, "ecs update-service", "ecs delete-service", "ecs run-task",
		"ecs stop-task", "ecs register-task-definition", "sts assume-role",
		"secretsmanager get-secret-value", "ssm get-parameter", "s3api get-object",
		"logs get-log-events", "logs filter-log-events", "iam create-user":
		return true
	}
	return false
}

// Permit accepts supported global options before or after a read. Normalize
// --name=value only in option positions. Never split the contents of a value.
func splitOption(arg string) (string, string, bool) {
	return strings.Cut(strings.TrimPrefix(arg, "--"), "=")
}

func acceptsOption(specs []policy.Option, name string) bool {
	switch name {
	case "region", "output", "no-cli-pager":
		return true
	}
	for _, spec := range specs {
		if name == spec.Name {
			return true
		}
	}
	return false
}

func OperationIndex(args []string) int {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "--") {
		key, _, inline := splitOption(args[i])
		switch key {
		case "no-cli-pager":
		case "region", "output":
			if !inline {
				i++
			}
		default:
			return -1
		}
		i++
	}
	return i
}

func (s Scope) Command(args []string) ([]string, error) {
	cmd, _, err := s.Evaluate(args)
	return cmd, err
}

// Keep the deciding rule with the actual check. Explanations use the same
// evaluation as dispatch and never need to match on an error message.
func (s Scope) Evaluate(args []string) ([]string, string, error) {
	if s.ValidateLocal() != nil {
		return nil, "aws.scope", policy.ScopeError("Missing or invalid AWS scope")
	}
	if len(args) > 32 {
		return nil, "aws.arguments", policy.Denied("Request exceeds the option limit")
	}
	i := OperationIndex(args)
	if i < 0 {
		return nil, "aws.options", policy.Denied("Global option outside policy. Use aws help")
	}
	if i+2 > len(args) {
		return nil, "aws.syntax", policy.UsageError("Expected a service and operation. Run aws help")
	}
	key := args[i] + " " + args[i+1]
	op, ok := Lookup(key)
	if !ok {
		return nil, "aws.catalog", policy.Denied("Read-only session. Only catalog reads are allowed. Run aws help")
	}
	specs := op.Options
	if s.Cluster == "" && op.NeedsCluster() {
		return nil, "aws.ecs.cluster", policy.ScopeError("ECS cluster reads are disabled for this checkout")
	}
	if err := s.Restriction(op); err != nil {
		return nil, "aws.permission", err
	}
	opts := make(map[string][]string)
	rest := slices.Concat(args[i+2:], args[:i])
	for len(rest) > 0 {
		if !strings.HasPrefix(rest[0], "--") {
			return nil, "aws.syntax", policy.UsageError("Unexpected value. Run aws " + key + " help")
		}
		k, v, inline := splitOption(rest[0])
		rest = rest[1:]
		if !acceptsOption(specs, k) {
			return nil, "aws.options", policy.Denied("Option outside policy. Run aws " + key + " help")
		}
		if opts[k] != nil {
			return nil, "aws.syntax", policy.UsageError("Specify --" + k + " only once")
		}
		if k == "no-cli-pager" {
			if inline {
				return nil, "aws.syntax", policy.UsageError("--no-cli-pager takes no value")
			}
			opts[k] = []string{"yes"}
			continue
		}
		if !inline && len(rest) > 0 && !strings.HasPrefix(rest[0], "--") {
			v, rest = rest[0], rest[1:]
		}
		if v == "" {
			return nil, "aws.syntax", policy.UsageError("Missing value for --" + k)
		}
		opts[k] = []string{v}
		if k == "services" && !inline {
			for len(rest) > 0 && !strings.HasPrefix(rest[0], "--") {
				opts[k] = append(opts[k], rest[0])
				rest = rest[1:]
			}
			if len(opts[k]) > 10 {
				return nil, "aws.ecs.services", policy.UsageError("Use up to 10 services per read")
			}
		}
	}
	if v := opts["region"]; v != nil && v[0] != s.Region {
		return nil, "aws.region", policy.ScopeError("Region differs from this session")
	}
	if v := opts["output"]; v != nil && v[0] != "json" {
		return nil, "aws.presentation", policy.UsageError("Use JSON output for this read")
	}
	cmd := strings.Fields(key)
	for _, spec := range specs {
		k, optional := spec.Name, spec.Optional
		values := opts[k]
		if values == nil && optional {
			continue
		}
		if values == nil && k == "cluster" && (s.Cluster == "*" || s.Cluster == "default") {
			// Match the AWS CLI's default cluster. Never redirect a request
			// to an unrelated pinned cluster.
			values = []string{"default"}
		}
		if values == nil {
			return nil, "aws.syntax", policy.UsageError("Missing --" + k + ". Run aws " + key + " help")
		}
		cmd = append(cmd, "--"+k)
		for _, raw := range values {
			v, valid := s.value(k, raw)
			if !valid {
				switch {
				case (k == "cluster" || k == "clusters") && s.Cluster != "*":
					return nil, "aws.ecs.cluster", policy.ScopeError("ECS cluster outside session scope")
				case strings.HasPrefix(raw, "arn:"):
					return nil, "aws.arn", policy.ScopeError("ARN must match the resource, account, region and cluster")
				case k == "max-items":
					return nil, "aws.max-items", policy.UsageError("Use --max-items 1 to 1000")
				default:
					return nil, "aws.syntax", policy.UsageError("Invalid --" + k + ". Run aws " + key + " help")
				}
			}
			if k == "cluster" {
				// Bind service, task and container instance ARNs to the
				// actual cluster, including in an unpinned session.
				s.Cluster = v
			}
			cmd = append(cmd, v)
		}
	}
	return cmd, op.Ref().ID, nil
}
