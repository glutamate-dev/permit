package ipc

import (
	"os"
	"path/filepath"
	"strings"
)

func ClientDir() string {
	if path := os.Getenv("PERMIT_SESSION"); path != "" {
		return path
	}
	// The per-session symlink is also usable by shells with a clean environment.
	path := filepath.Dir(os.Args[0])
	if strings.HasPrefix(path, "/private/tmp/permit-") {
		return path
	}
	return ""
}
