package session

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"runtime"

	"golang.org/x/term"

	"github.com/glutamate-dev/permit/internal/ipc"
)

func Interactive() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) && os.Getenv("TERM") != "dumb"
}

func LocalPaths() (string, string, error) {
	if ipc.ClientDir() != "" {
		return "", "", errors.New("already inside a Permit session. Use aws help")
	}
	if runtime.GOOS != "darwin" {
		return "", "", errors.New("native sessions currently require macOS")
	}
	u, err := user.Current()
	if err != nil || !filepath.IsAbs(u.HomeDir) || u.HomeDir != os.Getenv("HOME") {
		return "", "", errors.New("expected the current user's home directory")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", "", err
	}
	cwd, err = filepath.EvalSymlinks(cwd)
	return u.HomeDir, cwd, err
}

var AWSPaths = []string{"/opt/homebrew/bin/aws", "/usr/local/bin/aws"}

// Git runs programs named in these files. The operator's own git commands
// would run them outside the sandbox after the session.
func gitControls(workspace string) []string {
	var paths []string
	for _, name := range []string{"hooks", "config", "config.worktree", "commondir", "modules"} {
		paths = append(paths, filepath.Join(workspace, ".git", name))
	}
	return paths
}

// Linked worktrees keep .git elsewhere, outside the writable workspace.
func standardCheckout(dir string) bool {
	st, err := os.Lstat(filepath.Join(dir, ".git"))
	if err != nil || !st.IsDir() {
		return false
	}
	_, err = os.Lstat(filepath.Join(dir, ".git", "commondir"))
	return os.IsNotExist(err)
}
