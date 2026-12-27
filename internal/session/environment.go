package session

import (
	"os"
	"strings"
)

var blockedEnv = []string{
	"AWS_", "AMAZON_", "BOTO_", "PERMIT_", "PATH=",
	"GIT_", "GH_", "GITHUB_", "GITLAB_", "SSH_", "GPG_",
	"KUBE", "K8S_", "HELM_",
	"MYSQL", "MARIADB", "PG", "REDSHIFT", "DATABASE_", "DB_",
}

// Keep authentication material of every provider out of child processes.
// Permissions are never described here because they would go stale.
func environment(path string) []string {
	var env []string
	for _, v := range os.Environ() {
		if !hasPrefix(v, blockedEnv) {
			env = append(env, v)
		}
	}
	return append(env,
		"PATH="+path+":"+os.Getenv("PATH"),
		"PERMIT_SESSION="+path,
		"KUBECONFIG=/dev/null",
		"KUBECTL_KUBERC=false",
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
