// Package session starts the real programs behind the links on PATH and keeps
// the AWS login out of reach for agents.
package session

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/glutamate-dev/permit/internal/guide"
	"github.com/glutamate-dev/permit/internal/store"
)

// Variable names the agent of a session that Permit started.
const Variable = "PERMIT_SESSION"

// The same markers with which the AWS CLI reports a coding agent to
// CloudTrail, and the generic one that several agents set.
var markers = []struct{ name, value, agent string }{
	{"CLAUDECODE", "1", "claude"}, {"CODEX_THREAD_ID", "", "codex"}, {"GEMINI_CLI", "1", "agent"}, {"KIRO_SESSION_ID", "", "agent"},
	{"OPENCODE", "", "agent"}, {"ANTIGRAVITY_AGENT", "", "agent"}, {"AMP_CURRENT_THREAD_ID", "", "agent"}, {"PI_CODING_AGENT", "true", "agent"},
	{"COPILOT_CLI", "1", "agent"}, {"CURSOR_AGENT", "1", "agent"}, {"AI_AGENT", "", "agent"},
}

// Agent guesses which agent runs this command, or returns nothing for a
// person. An agent can remove its marker, so this guides and does not protect.
// The sandbox does.
func Agent(home string) string {
	for _, m := range markers {
		if v := os.Getenv(m.name); v != "" && (m.value == "" || v == m.value) {
			return m.agent
		}
	}
	if v := os.Getenv(Variable); v == "claude" || v == "codex" {
		return v
	}
	if Inside(home) {
		return "agent"
	}
	return ""
}

// Inside reports whether a sandbox hides Permit's own files or the login.
func Inside(home string) bool {
	for _, path := range []string{store.Dir(home), filepath.Join(home, ".aws")} {
		d, err := os.Open(path)
		if err == nil {
			_, err = d.Readdirnames(1)
			d.Close()
		}
		if errors.Is(err, syscall.EPERM) {
			return true
		}
	}
	return false
}

// Real returns the first program of that name on PATH that is not a link of
// Permit.
func Real(home, name string) string {
	bin, _ := os.Stat(store.Bin(home))
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if st, err := os.Stat(dir); !filepath.IsAbs(dir) || err != nil || bin != nil && os.SameFile(st, bin) {
			continue
		}
		path := filepath.Join(dir, name)
		if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 {
			return path
		}
	}
	return ""
}

// Start replaces this process with the real program.
func Start(home, name string, args []string) error {
	path := Real(home, name)
	if path == "" {
		return errors.New(name + " is not installed, or not on PATH")
	}
	env := os.Environ()
	if name == "claude" || name == "codex" {
		if Inside(home) {
			return syscall.Exec(path, append([]string{name}, args...), env)
		}
		env = environment(env, home, name)
	}
	if name != "claude" {
		return syscall.Exec(path, append([]string{name}, args...), env)
	}
	args, err := withNote(args, guide.Start(name))
	if err != nil {
		return err
	}
	box, err := Seatbelt(home)
	if err != nil {
		return err
	}
	return syscall.Exec("/usr/bin/sandbox-exec", slices.Concat([]string{"sandbox-exec"}, box, []string{path}, args), env)
}

// logins can be used without ~/.aws. The key for Bedrock is missing on purpose,
// since it opens nothing else and Claude Code may need it.
var logins = []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN",
	"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"}

func environment(env []string, home, agent string) []string {
	path := ""
	env = slices.DeleteFunc(slices.Clone(env), func(v string) bool {
		name, value, _ := strings.Cut(v, "=")
		if name == "PATH" {
			path = value
		}
		return name == "PATH" || name == Variable || slices.Contains(logins, name)
	})
	return append(env, "PATH="+store.Bin(home)+":"+path, Variable+"="+agent)
}

// withNote adds Permit's text to the system prompt and keeps the person's own.
func withNote(args []string, note string) ([]string, error) {
	const option, file = "--append-system-prompt", "--append-system-prompt-file"
	var rest []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		name, value, inline := strings.Cut(args[i], "=")
		if name != option && name != file {
			rest = append(rest, args[i])
			continue
		}
		if !inline {
			if i++; i == len(args) {
				return nil, errors.New("missing value for " + name)
			}
			value = args[i]
		}
		if name == file {
			data, err := os.ReadFile(value)
			if err != nil {
				return nil, err
			}
			value = string(data)
		}
		note += "\n\n" + value
	}
	return append([]string{option, note}, rest...), nil
}
