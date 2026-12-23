package aws

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	NamePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$`)
	SimpleID    = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,254}$`)
	metadata    = regexp.MustCompile(`^[A-Za-z0-9_./:+@=-]{1,1000}$`)
)

func (s Scope) value(key, v string) (string, bool) {
	switch key {
	case "max-items":
		n, err := strconv.Atoi(v)
		return v, err == nil && n >= 1 && n <= 1000 && v == strconv.Itoa(n)
	case "cluster", "clusters":
		v = strings.TrimPrefix(v, "arn:aws:ecs:"+s.Region+":"+s.Account+":cluster/")
		if s.Cluster == "*" {
			return v, SimpleID.MatchString(v)
		}
		return s.Cluster, s.Cluster != "" && v == s.Cluster
	case "services", "service-name":
		v = strings.TrimPrefix(v, "arn:aws:ecs:"+s.Region+":"+s.Account+":service/"+s.Cluster+"/")
		return v, SimpleID.MatchString(v)
	case "tasks", "container-instances":
		// AWS list operations return long ARNs. Only accept this account and cluster.
		resource := "task"
		if key == "container-instances" {
			resource = "container-instance"
		}
		v = strings.TrimPrefix(v, "arn:aws:ecs:"+s.Region+":"+s.Account+":"+resource+"/"+s.Cluster+"/")
		return v, SimpleID.MatchString(v)
	case "task-definition":
		v = strings.TrimPrefix(v, "arn:aws:ecs:"+s.Region+":"+s.Account+":task-definition/")
		return v, regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,254}(:[0-9]+)?$`).MatchString(v)
	case "target-group-arn":
		id, ok := strings.CutPrefix(v, "arn:aws:elasticloadbalancing:"+s.Region+":"+s.Account+":targetgroup/")
		return v, ok && regexp.MustCompile(`^[a-zA-Z0-9-]+/[0-9a-f]{16}$`).MatchString(id)
	case "desired-status":
		return v, v == "RUNNING" || v == "STOPPED" || v == "PENDING"
	case "namespace", "repository-name", "repository-names", "log-group-name-prefix":
		return v, regexp.MustCompile(`^/?[A-Za-z0-9_][A-Za-z0-9_./-]{0,254}$`).MatchString(v) && !strings.Contains(v, "..") && !strings.Contains(v, "//")
	default:
		return v, NamePattern.MatchString(v)
	}
}
