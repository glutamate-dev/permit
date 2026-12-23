package main

import (
	"errors"
	"slices"
	"strings"
)

// Hints are made only from static text and recognized catalog names. Neither
// rejected arguments nor the host CLI's stderr belong in agent feedback.
type requestError struct {
	Code string
	Hint string
}

func (e *requestError) Error() string {
	if e.Code == "usage" {
		return "Permit [usage] · " + e.Hint
	}
	return "Permit denied [" + e.Code + "] · " + e.Hint
}

func (e *requestError) Unwrap() error { return errDenied }

func usageError(hint string) error  { return &requestError{"usage", hint} }
func scopeError(hint string) error  { return &requestError{"scope", hint} }
func policyError(hint string) error { return &requestError{"policy", hint} }

func requestCode(err error) string {
	var problem *requestError
	if errors.As(err, &problem) {
		return problem.Code
	}
	if errors.Is(err, errDenied) {
		return "policy"
	}
	return "failed"
}

// Only catalog names and these common blocks can enter history. Never use
// caller-supplied strings as action labels, even if they look like AWS names.
func knownAction(key string) bool {
	if _, ok := operations[key]; ok {
		return true
	}
	switch key {
	case "explain aws":
		return true
	case "changes propose", "changes status", "changes scope", "changes review", "changes approve", "changes reject", "changes rollback":
		return true
	case "kubectl scope", "kubectl get", "kubectl logs", "kubectl describe", "kubectl patch",
		"kubectl exec", "kubectl apply", "kubectl delete",
		"git scope", "git fetch", "git push",
		"mysql query", "mysql scope", "redshift query", "redshift scope",
		summaryKey, "ecs update-service", "ecs delete-service", "ecs run-task",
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

func acceptsOption(specs []string, name string) bool {
	switch name {
	case "region", "output", "no-cli-pager":
		return true
	}
	for _, spec := range specs {
		if name == strings.TrimSuffix(spec, "?") {
			return true
		}
	}
	return false
}

func operationIndex(args []string) int {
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

func (s scope) command(args []string) ([]string, error) {
	cmd, _, err := s.evaluateAWS(args)
	return cmd, err
}

// Keep the deciding rule with the actual check. Explanations use the same
// evaluation as dispatch and never need to match on an error message.
func (s scope) evaluateAWS(args []string) ([]string, string, error) {
	if len(args) > 32 {
		return nil, "aws.arguments", policyError("Request exceeds the option limit")
	}
	i := operationIndex(args)
	if i < 0 {
		return nil, "aws.options", policyError("Global option outside policy. Use aws help")
	}
	if i+2 > len(args) {
		return nil, "aws.syntax", usageError("Expected a service and operation. Run aws help")
	}
	key := args[i] + " " + args[i+1]
	op, ok := awsOperation(key)
	if !ok {
		return nil, "aws.catalog", policyError("Read-only session. Only catalog reads are allowed. Run aws help")
	}
	specs := strings.Fields(op.options)
	if s.Cluster == "" && (slices.Contains(specs, "cluster") || slices.Contains(specs, "clusters")) {
		return nil, "aws.ecs.cluster", scopeError("ECS cluster reads are disabled for this checkout")
	}
	opts := make(map[string][]string)
	rest := slices.Concat(args[i+2:], args[:i])
	for len(rest) > 0 {
		if !strings.HasPrefix(rest[0], "--") {
			return nil, "aws.syntax", usageError("Unexpected value. Run aws " + key + " help")
		}
		k, v, inline := splitOption(rest[0])
		rest = rest[1:]
		if !acceptsOption(specs, k) {
			return nil, "aws.options", policyError("Option outside policy. Run aws " + key + " help")
		}
		if opts[k] != nil {
			return nil, "aws.syntax", usageError("Specify --" + k + " only once")
		}
		if k == "no-cli-pager" {
			if inline {
				return nil, "aws.syntax", usageError("--no-cli-pager takes no value")
			}
			opts[k] = []string{"yes"}
			continue
		}
		if !inline && len(rest) > 0 && !strings.HasPrefix(rest[0], "--") {
			v, rest = rest[0], rest[1:]
		}
		if v == "" {
			return nil, "aws.syntax", usageError("Missing value for --" + k)
		}
		opts[k] = []string{v}
		if k == "services" && !inline {
			for len(rest) > 0 && !strings.HasPrefix(rest[0], "--") {
				opts[k] = append(opts[k], rest[0])
				rest = rest[1:]
			}
			if len(opts[k]) > 10 {
				return nil, "aws.ecs.services", usageError("Use up to 10 services per read")
			}
		}
	}
	if v := opts["region"]; v != nil && v[0] != s.Region {
		return nil, "aws.region", scopeError("Region differs from this session")
	}
	if v := opts["output"]; v != nil && v[0] != "json" {
		return nil, "aws.presentation", usageError("Use JSON output for this read")
	}
	cmd := strings.Fields(key)
	for _, spec := range specs {
		k, optional := strings.CutSuffix(spec, "?")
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
			return nil, "aws.syntax", usageError("Missing --" + k + ". Run aws " + key + " help")
		}
		cmd = append(cmd, "--"+k)
		for _, raw := range values {
			v, valid := s.value(k, raw)
			if !valid {
				switch {
				case (k == "cluster" || k == "clusters") && s.Cluster != "*":
					return nil, "aws.ecs.cluster", scopeError("ECS cluster outside session scope")
				case strings.HasPrefix(raw, "arn:"):
					return nil, "aws.arn", scopeError("ARN must match the resource, account, region and cluster")
				case k == "max-items":
					return nil, "aws.max-items", usageError("Use --max-items 1 to 1000")
				default:
					return nil, "aws.syntax", usageError("Invalid --" + k + ". Run aws " + key + " help")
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
	return cmd, "aws.catalog", nil
}
