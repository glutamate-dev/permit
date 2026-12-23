package kube

import (
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/policy"
)

var Label = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

func ValidName(s string) bool {
	if len(s) > 253 {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if !Label.MatchString(part) {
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

type Request struct {
	kubeResource
	namespace, Name, Path string
	container             string
	Tail                  int
}

var errKubePolicy = policy.Denied("Outside Kubernetes policy. Run kubectl help")

var errKubeUsage = policy.UsageError("Check the resource, name and options with kubectl help")

const (
	LogBytes    = 16 << 10
	maxLogLines = 100
	maxObjects  = 100
)

// Keep the verb, when known, for history even if a later option is denied.
func Args(args []string) ([]string, map[string]string, error) {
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

func (g Grant) Parse(args []string) (Request, error) {
	var r Request
	if len(args) < 2 || len(args) > 18 || args[0] != "kubectl" || !Label.MatchString(g.Namespace) {
		return r, errKubePolicy
	}
	if slices.Equal(args, []string{"kubectl", "scope"}) {
		return r, nil
	}
	// Parse again on the host. No option or resource path is forwarded.
	words, opts, err := Args(args)
	if err != nil {
		return r, err
	}
	if len(words) < 2 || len(words) > 3 {
		return r, errKubeUsage
	}
	if ns := opts["--namespace"]; ns != "" && ns != g.Namespace {
		return r, policy.ScopeError("Namespace outside this grant")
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
	if resource == "" || (joined || len(words) == 3 || verb != "get") && !ValidName(name) {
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
	r.Path = prefix + r.version + "/namespaces/" + g.Namespace + "/" + r.plural
	r.Name = name
	if name != "" {
		r.Path += "/" + name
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
			r.Path += "?limit=" + strconv.Itoa(maxObjects)
		}
	case "logs":
		if !g.Logs {
			return r, policy.ScopeError("Container logs were not granted")
		}
		if r.kind != "Pod" || name == "" || opts["--output"] != "" {
			return r, errKubePolicy
		}
		r.Tail = 50
		since := 15 * time.Minute
		if v := opts["--tail"]; v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > maxLogLines {
				return r, errKubeUsage
			}
			r.Tail = n
		}
		if v := opts["--since"]; v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d < time.Second || d > time.Hour || d%time.Second != 0 {
				return r, errKubeUsage
			}
			since = d
		}
		q := url.Values{"sinceSeconds": {strconv.Itoa(int(since / time.Second))}, "tailLines": {strconv.Itoa(r.Tail)}, "limitBytes": {strconv.Itoa(LogBytes)}}
		if v := opts["--container"]; v != "" {
			if !Label.MatchString(v) {
				return r, errKubeUsage
			}
			r.container = v
			q.Set("container", v)
		}
		if v := opts["--previous"]; v != "" {
			if v != "true" {
				return r, errKubeUsage
			}
			q.Set("previous", "true")
		}
		r.Path += "/log?" + q.Encode()
	default:
		return r, errKubePolicy
	}
	return r, nil
}
