// Package aws defines the request grammar, scope checks, approved name
// paths and projection for each AWS read. It never invokes an AWS client.
package aws

import (
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/policy"
)

type Operation struct {
	Key      string
	Revision int
	IAM      string
	Options  []policy.Option
	Fields   []string
	Names    []string
}

func (op Operation) Ref() policy.Ref {
	return policy.Builtin("aws."+strings.ReplaceAll(op.Key, " ", "."), op.Revision)
}

func (op Operation) HasOption(name string) bool {
	return slices.ContainsFunc(op.Options, func(o policy.Option) bool { return o.Name == name })
}

func (op Operation) NeedsCluster() bool { return op.HasOption("cluster") || op.HasOption("clusters") }

func (op Operation) Actions() []string {
	if op.Key == SummaryKey {
		return []string{operations["ecs list-services"].IAM, operations["ecs describe-services"].IAM}
	}
	return []string{op.IAM}
}

// A compound operation may never bypass either underlying permission.
const SummaryKey = "ecs service-status"

var summaryOperation = Operation{
	Key: SummaryKey, Revision: 1, IAM: "ECS · Permit summary",
	Options: []policy.Option{{Name: "cluster", Limit: "session cluster", Resource: true}},
	Names:   []string{"cluster", "services.serviceName"},
	Fields: []string{"cluster", "services.serviceName", "services.status", "services.runningCount",
		"services.desiredCount", "services.pendingCount", "unknown", "_permitTruncated", "_permitOmitted"},
}

var operations = index(ecsReads, computeReads, networkReads, storageReads, operationsReads)

func index(groups ...[]Operation) map[string]Operation {
	result := map[string]Operation{}
	for _, group := range groups {
		for _, op := range group {
			if _, exists := result[op.Key]; exists || op.Key == SummaryKey {
				panic("duplicate AWS rule " + op.Key)
			}
			result[op.Key] = op
		}
	}
	return result
}

// Callers receive their own copy of the definition. A UI or review
// snapshot must never be able to mutate the installed catalog.
func (op Operation) clone() Operation {
	op.Options = slices.Clone(op.Options)
	op.Names = slices.Clone(op.Names)
	op.Fields = slices.Clone(op.Fields)
	return op
}

func Lookup(key string) (Operation, bool) {
	if key == SummaryKey {
		return summaryOperation.clone(), true
	}
	op, ok := operations[key]
	return op.clone(), ok
}

func Syntax(key string, op Operation) string {
	for _, opt := range op.Options {
		arg := "--" + opt.Name + " VALUE"
		if opt.Optional {
			arg = "[" + arg + "]"
		}
		key += " " + arg
	}
	return key
}

func (op Operation) rule(cluster string) policy.Rule {
	example := "aws " + op.Key
	for _, o := range op.Options {
		if o.Optional {
			continue
		}
		value := "example"
		switch o.Name {
		case "cluster", "clusters":
			value = cluster
			if cluster == "*" {
				value = "default"
			}
		case "target-group-arn":
			value = "arn:aws:elasticloadbalancing:eu-central-1:000000000000:targetgroup/demo/0123456789abcdef"
		}
		example += " --" + o.Name + " " + value
	}
	limits := []string{"verified identity", "first page unless max-items is specified"}
	if op.NeedsCluster() {
		limits = append(limits, "ECS cluster scope")
	}
	if op.Key == SummaryKey {
		limits = append(limits, "up to 100 services in batches of 10")
	}
	return policy.Rule{Ref: op.Ref(), Action: op.Key, Effect: policy.Allow, Capability: "aws.metadata",
		Requires: op.Actions(), Options: op.Options, Limits: limits, Fields: op.Fields, Names: op.Names,
		Example: example, Blocked: example + " --debug"}
}
