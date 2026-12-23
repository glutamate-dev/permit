package session

import (
	"errors"
	"os"
	"path/filepath"
)

// Git runs programs named in these files. The operator's own git commands
// would run them outside the sandbox after the session.
func GitControls(workspace string) []string {
	var paths []string
	for _, name := range []string{"hooks", "config", "config.worktree", "commondir", "modules"} {
		paths = append(paths, filepath.Join(workspace, ".git", name))
	}
	return paths
}

var gitPaths = []string{"/opt/homebrew/bin/git", "/usr/local/bin/git", "/usr/bin/git"}

func GitProgram() (string, error) {
	for _, path := range gitPaths {
		if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() {
			return path, nil
		}
	}
	return "", errors.New("Expected Git from Homebrew or the Xcode command line tools")
}
