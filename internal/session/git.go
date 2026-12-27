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

// Linked worktrees keep .git elsewhere, outside the writable workspace.
func StandardCheckout(dir string) bool {
	st, err := os.Lstat(filepath.Join(dir, ".git"))
	if err != nil || !st.IsDir() {
		return false
	}
	_, err = os.Lstat(filepath.Join(dir, ".git", "commondir"))
	return os.IsNotExist(err)
}

// Known places where a sandboxed process could pick up a push credential.
func gitCredentials(home string) []string {
	var paths []string
	for _, name := range []string{".ssh", ".gnupg", ".git-credentials", ".config/git/credentials", ".config/gh", ".netrc"} {
		paths = append(paths, filepath.Join(home, name))
	}
	if sock := os.Getenv("SSH_AUTH_SOCK"); filepath.IsAbs(sock) {
		paths = append(paths, filepath.Clean(sock))
	}
	for _, dir := range []string{"/opt/homebrew/bin", "/opt/homebrew/opt/git/libexec/git-core", "/usr/local/bin", "/usr/local/opt/git/libexec/git-core",
		"/Library/Developer/CommandLineTools/usr/libexec/git-core", "/Applications/Xcode.app/Contents/Developer/usr/libexec/git-core"} {
		helper := filepath.Join(dir, "git-credential-osxkeychain")
		if _, err := os.Stat(helper); err == nil {
			paths = append(paths, helper)
		}
	}
	return paths
}
