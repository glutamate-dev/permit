package session

import (
	"os"
	"strings"
)

// Keep authentication material out of child processes. PERMIT_* values
// are fresh, informational hints for the proxies and the shell.
func (s Options) environment(path string) []string {
	blocked := []string{"AWS_", "AMAZON_", "BOTO_", "PERMIT_", "PATH="}
	if s.Git != nil {
		blocked = append(blocked, "GIT_", "GH_", "GITHUB_", "GITLAB_", "SSH_", "GPG_")
	}
	if s.Kube != nil || s.Changes {
		blocked = append(blocked, "KUBE", "K8S_", "HELM_")
	}
	if s.Database != "" || s.Kube != nil || s.Changes {
		blocked = append(blocked, "MYSQL", "MARIADB", "PG", "REDSHIFT", "DATABASE_", "DB_")
	}

	var env []string
	for _, v := range os.Environ() {
		if !hasPrefix(v, blocked) {
			env = append(env, v)
		}
	}
	if s.Kube != nil || s.Changes {
		env = append(env, "KUBECONFIG=/dev/null", "KUBECTL_KUBERC=false")
	}
	mode := "live"
	switch {
	case s.Git != nil:
		mode = "git"
		env = append(env, "PERMIT_GIT_REMOTE="+s.Git.Remote)
	case s.Changes:
		mode = "changes"
	case s.Kube != nil:
		mode = "kubectl"
	case s.Database != "":
		mode = string(s.Database)
	}
	return append(env,
		"PERMIT_PRESET="+s.Preset,
		"PERMIT_DENY="+s.Deny,
		"PATH="+path+":"+os.Getenv("PATH"),
		"PERMIT_SESSION="+path,
		"PERMIT_MODE="+mode,
		"PERMIT_ECS_CLUSTER="+s.Cluster,
		"AWS_CONFIG_FILE=/dev/null",
		"AWS_SHARED_CREDENTIALS_FILE=/dev/null",
		"AWS_EC2_METADATA_DISABLED=true",
		"BOTO_CONFIG=/dev/null")
}

func hasPrefix(value string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(value, p) {
			return true
		}
	}
	return false
}
