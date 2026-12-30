package session

import (
	"os"
	"strings"
)

var blockedEnv = []string{"AWS_", "AMAZON_", "BOTO_", "PERMIT_", "PATH="}

// Keep AWS authentication material out of child processes. Other
// credentials are outside Permit's scope and pass through unchanged.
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
