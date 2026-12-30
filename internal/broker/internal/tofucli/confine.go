package tofucli

import (
	"path/filepath"
	"strconv"
	"strings"
)

type phase int

const (
	// install links the approved providers. It gets no network and no login.
	install phase = iota
	// run evaluates the configuration and starts providers.
	run
)

// confinement returns the arguments of sandbox-exec. Everything is denied
// unless listed. Paths are parameters and never become profile source.
func (w *Workspace) confinement(p phase, proxy int) []string {
	var args []string
	param := func(path string) string {
		key := "P" + strconv.Itoa(len(args)/2)
		args = append(args, "-D", key+"="+path)
		return `(param "` + key + `")`
	}
	program := param(w.path("bin/tofu"))
	work, tmp, home, plugins := param(w.path("work")), param(w.path("t")), param(w.path("home")), param(w.path("plugins"))
	own := "(subpath " + work + ") (subpath " + tmp + ") (subpath " + home + ")"
	rules := []string{
		`(version 1)(deny default)(import "system.sb")`,
		"(allow process-fork)(allow signal (target same-sandbox))",
		"(allow process-exec (literal " + program + "))",
		"(allow file-read* " + own + " (subpath " + plugins + ") (literal " + program + "))",
		"(allow file-write* " + own + ")",
		// Providers talk to OpenTofu through a socket in the private directory.
		"(allow network-bind network-inbound network-outbound (subpath " + tmp + "))",
		// macOS checks the certificates of AWS in a separate process.
		`(allow mach-lookup (global-name "com.apple.trustd.agent"))`,
	}
	for dir := w.root; dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		rules = append(rules, "(allow file-read-metadata (literal "+param(dir)+"))")
	}
	if p == run {
		for _, path := range w.providers {
			rules = append(rules, "(allow process-exec (literal "+param(path)+"))")
		}
		if path, ok := w.localState(); ok {
			// The state, its backup and its lock share a prefix or directory.
			state := "(literal " + param(path) + ") (literal " + param(path+".backup") + ") (literal " + param(filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".lock.info")) + ")"
			rules = append(rules, "(allow file-read* file-write* "+state+")")
			for dir := filepath.Dir(path); dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
				rules = append(rules, "(allow file-read-metadata (literal "+param(dir)+"))")
			}
		}
	}
	if proxy != 0 {
		rules = append(rules, `(allow network-outbound (remote ip "localhost:`+strconv.Itoa(proxy)+`"))`)
	}
	return append(args, "-p", strings.Join(rules, ""))
}

// localState returns the state file of a target that keeps it on this Mac.
func (w *Workspace) localState() (string, bool) {
	path, ok := w.backend.Config["path"].(string)
	return path, ok && w.backend.Type == "local" && filepath.IsAbs(path)
}
