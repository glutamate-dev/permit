package session

import (
	"os"
	"path/filepath"

	"github.com/glutamate-dev/permit/internal/settings"
)

const (
	Person = "person"
	Agent  = "agent"
	Script = "script" // nobody can answer a question
)

// The same markers with which the AWS CLI reports a coding agent to
// CloudTrail, and the generic one that several agents set.
var agentMarkers = []struct{ name, value, caller string }{
	{"CLAUDECODE", "1", "claude"}, {"CODEX_THREAD_ID", "", "codex"}, {"GEMINI_CLI", "1", Agent}, {"KIRO_SESSION_ID", "", Agent},
	{"OPENCODE", "", Agent}, {"ANTIGRAVITY_AGENT", "", Agent}, {"AMP_CURRENT_THREAD_ID", "", Agent}, {"PI_CODING_AGENT", "true", Agent},
	{"COPILOT_CLI", "1", Agent}, {"CURSOR_AGENT", "1", Agent}, {"AI_AGENT", "", Agent},
}

// Caller guesses who runs a command outside a session. An agent can remove
// its marker, so this guides and does not protect.
func Caller(terminal bool) string {
	for _, m := range agentMarkers {
		if v := os.Getenv(m.name); v != "" && (m.value == "" || v == m.value) {
			return m.caller
		}
	}
	if !terminal {
		return Script
	}
	return Person
}

// WrapperDir holds the aws link that stands before the real CLI on PATH.
func WrapperDir(home string) string { return filepath.Join(settings.Root(home), "bin") }

// FindAWS returns the first aws program on PATH that is not Permit's own.
func FindAWS(home string) string {
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if !filepath.IsAbs(dir) || filepath.Clean(dir) == WrapperDir(home) {
			continue
		}
		path := filepath.Join(dir, "aws")
		if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 {
			return path
		}
	}
	return ""
}
