package kube

import (
	"encoding/json"
	"fmt"

	"github.com/glutamate-dev/permit/internal/policy"
)

func (g Grant) Rules(source string) policy.Snapshot {
	scope := policy.Scope{Source: source, Grant: g.Name, Namespace: g.Namespace}
	var kinds []string
	for _, r := range kubeResources {
		kinds = append(kinds, r.plural)
	}
	rules := []policy.Rule{{
		Ref: policy.Builtin("kube.scope", 1), Action: "kubectl scope",
		Capability: "kube.scope", Effect: policy.Allow,
		Fields:  []string{"namespace", "logs"},
		Example: "kubectl scope", Blocked: "kubectl config view",
	}}
	for _, verb := range []string{"get", "describe"} {
		rules = append(rules, policy.Rule{
			Ref: policy.Builtin("kube."+verb, 1), Action: "kubectl " + verb,
			Capability: "kube.workloads", Effect: policy.Allow,
			Requires: kinds,
			Limits:   []string{"one namespace", fmt.Sprintf("up to %d objects", maxObjects), "operational metadata only"},
			Fields: []string{
				"kind", "apiVersion", "metadata.name", "metadata.namespace",
				"generation and timestamps", "workload owners", "container names",
				"replica counts", "health and conditions",
			},
			Names:   []string{"metadata.name"},
			Example: "kubectl " + verb + " pod api", Blocked: "kubectl " + verb + " secret key",
		})
	}
	if g.Logs {
		rules = append(rules, policy.Rule{
			Ref: policy.Builtin("kube.logs", 1), Action: "kubectl logs",
			Capability: "kube.logs", Effect: policy.Allow,
			Names:   []string{"pod", "selected container"},
			Limits:  []string{"one pod", fmt.Sprintf("1..%d lines", maxLogLines), "1s..1h", fmt.Sprintf("%d KiB", LogBytes>>10)},
			Fields:  []string{"lines", "_permitTruncated"},
			Example: "kubectl logs api --tail 10", Blocked: "kubectl logs api --follow",
		})
	}
	return policy.Effective(scope, rules...)
}

func (g Grant) Compile(args []string, source string) (Request, policy.Decision) {
	req, err := g.Parse(args)
	words, _, _ := Args(args)
	verb, action := "unknown", "unknown"
	if len(args) > 0 && args[0] == "kubectl" && len(words) > 0 {
		switch words[0] {
		case "scope", "get", "describe", "logs", "exec", "apply", "patch", "delete":
			verb, action = words[0], "kubectl "+words[0]
		}
	}
	d := g.Rules(source).Resolve("kube."+verb, action, "Read within the approved namespace and resource limits", err)
	if d.Effect != policy.Allow {
		return Request{}, d
	}
	return req, d
}

func (r Request) Requested() []policy.Resource {
	if r.Name == "" {
		return nil
	}
	names := []policy.Resource{{Kind: r.plural, Name: r.namespace + "/" + r.Name}}
	if r.container != "" {
		names = append(names, policy.Resource{Kind: "container", Name: r.namespace + "/" + r.Name + "/" + r.container})
	}
	return names
}

// Only projected object names are retained. Even JSON-shaped log lines
// never reach the metadata decoder.
func (r Request) Returned(data []byte) []policy.Resource {
	if r.Tail > 0 || r.Path == "" {
		return nil
	}
	if r.Name != "" {
		return r.Requested()
	}
	var list struct{ Items []kubeObject }
	if json.Unmarshal(data, &list) != nil {
		return nil
	}
	var names []policy.Resource
	for _, item := range list.Items {
		if item.Metadata.Namespace == r.namespace && ValidName(item.Metadata.Name) {
			names = append(names, policy.Resource{Kind: r.plural, Name: r.namespace + "/" + item.Metadata.Name})
		}
	}
	return names
}
