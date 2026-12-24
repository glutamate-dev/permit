package session

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// The broker runs programs, libraries and interpreters from these trees with
// real credentials. Protecting only the aws entry point is not enough.
var hostPrefixes = []string{"/opt/homebrew", "/usr/local"}

var errWorkspace = errors.New("start in a project directory. Permit cannot protect the host from a session in your home directory, one of its parents or a system tool directory")

// Compare files, not strings. A path can differ in case on macOS.
func Contains(parent, child string) bool {
	want, err := os.Stat(parent)
	if err != nil {
		return false
	}
	for {
		if info, err := os.Stat(child); err == nil && os.SameFile(want, info) {
			return true
		}
		if filepath.Dir(child) == child {
			return false
		}
		child = filepath.Dir(child)
	}
}

// The workspace is writable except for explicit protections.
func CheckWorkspace(home, workspace string) error {
	if Contains(workspace, home) {
		return errWorkspace
	}
	for _, prefix := range hostPrefixes {
		if Contains(workspace, prefix) || Contains(prefix, workspace) {
			return errWorkspace
		}
	}
	return nil
}

// Collects sandbox-exec -D arguments. Paths never become profile source.
type params []string

// Always emit a filter, since a rule without one matches every path. With no
// paths sandbox-exec rejects the profile and the session does not start.
func (p *params) match(filter string, paths []string) string {
	var out strings.Builder
	out.WriteString("(require-any")
	for _, path := range paths {
		key := "PATH_" + strconv.Itoa(len(*p)/2)
		*p = append(*p, "-D", key+"="+path)
		out.WriteString(" (" + filter + ` (param "` + key + `"))`)
	}
	return out.String() + ")"
}

func writableRoots(agent, home, workspace string) ([]string, error) {
	roots := []string{workspace, "/private/tmp", os.TempDir()}
	for _, name := range []string{"Library/Caches", ".cache", ".npm", "go/pkg"} {
		roots = append(roots, filepath.Join(home, name))
	}
	if agent == "claude" {
		state := os.Getenv("CLAUDE_CONFIG_DIR")
		if state == "" {
			state = filepath.Join(home, ".claude")
		}
		roots = append(roots, state)
	}
	for i, path := range roots {
		path, err := filepath.Abs(path)
		if err != nil || Contains(path, home) {
			return nil, errors.New("expected temporary, cache and agent directories below the home directory or outside it")
		}
		roots[i] = path
	}
	return ResolvePaths(roots)
}

// Return sandbox-exec arguments. The last matching rule wins. Writes start
// denied so that a session cannot change code that runs outside the sandbox.
func Seatbelt(agent, home, workspace string, program, protected []string) ([]string, error) {
	roots, err := writableRoots(agent, home, workspace)
	if err != nil {
		return nil, err
	}
	tools, err := ResolvePaths(hostPrefixes)
	if err != nil {
		return nil, err
	}
	tools = append(tools, program...)
	var p params
	rules := []string{
		"(version 1)(allow default)(deny file-write*)",
		"(allow file-write* " + p.match("subpath", append([]string{"/dev"}, roots...)) + ")",
	}
	if agent == "claude" && os.Getenv("CLAUDE_CONFIG_DIR") == "" {
		// Includes the lock and temporary files next to the state file.
		rules = append(rules, "(allow file-write* "+p.match("prefix", []string{filepath.Join(home, ".claude.json")})+")")
	}
	// Rules match names. Renaming a parent would move a protected file to an
	// unprotected name. A root swapped for a symlink would widen a later session.
	pinned := slices.Clone(roots)
	for _, path := range slices.Concat(tools, protected) {
		for dir := filepath.Dir(path); dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
			pinned = append(pinned, dir)
		}
	}
	slices.Sort(pinned)
	pins := p.match("literal", slices.Compact(pinned))
	rules = append(rules,
		"(deny file-write* "+p.match("subpath", tools)+")",
		"(deny file-read* file-write* "+p.match("subpath", protected)+")",
		// Agent sockets hand out signatures and logins without a file read.
		"(deny network-outbound "+p.match("subpath", protected)+")",
		"(deny file-write-unlink "+pins+")",
		"(deny file-write-create (require-all (vnode-type SYMLINK) "+pins+"))",
		// Launched apps and jobs would run without this profile.
		"(deny lsopen)(deny appleevent-send)(deny job-creation)")
	if agent == "sh" {
		rules = append(rules, "(deny network*)")
	}
	return append(p, "-p", strings.Join(rules, "")), nil
}
