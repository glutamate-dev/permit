package session

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/settings"
)

// Static, reviewable functions work in Bash and Zsh. Even if the executable
// disappears, a failed invocation cannot fall through to a bare agent.
func ShellInit(w io.Writer, exe string) error {
	if !filepath.IsAbs(exe) || strings.ContainsAny(exe, "\r\n") {
		return errors.New("expected an absolute Permit path")
	}
	for _, name := range []string{"claude", "codex"} {
		if _, err := fmt.Fprintf(w, "%s() { command '%s' local %s \"$@\"; }\n", name, strings.ReplaceAll(exe, "'", "'\\''"), name); err != nil {
			return err
		}
	}
	return nil
}

// InstallWrapper links aws to Permit in a private directory and prints the
// line that puts it first on PATH. Programs started from that shell inherit it.
func InstallWrapper(w io.Writer, home, exe string) error {
	if !filepath.IsAbs(exe) || strings.ContainsAny(exe+home, "\r\n") {
		return errors.New("expected an absolute Permit path")
	}
	if err := settings.CheckDir(home, true); err != nil {
		return err
	}
	dir := WrapperDir(home)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	link := filepath.Join(dir, "aws")
	if target, err := os.Readlink(link); err != nil || target != exe {
		if st, err := os.Lstat(link); err == nil && st.Mode()&os.ModeSymlink == 0 {
			return errors.New("unexpected file in place of Permit's aws link")
		}
		next := fmt.Sprintf("%s.%d", link, os.Getpid())
		if err := os.Symlink(exe, next); err != nil {
			return err
		}
		if err := os.Rename(next, link); err != nil {
			os.Remove(next)
			return err
		}
	}
	quoted := "'" + strings.ReplaceAll(dir, "'", "'\\''") + "'"
	_, err := fmt.Fprintf(w, "case \":$PATH:\" in *:%s:*) ;; *) export PATH=%s:\"$PATH\" ;; esac\n", quoted, quoted)
	return err
}

// Forward common workflow arguments without letting a CLI switch change
// the workspace, sandbox, permission profile, server, or agent instructions.
// Fence positional prompts so even a prompt named like a subcommand is data.
func AgentArgs(agent string, args []string) ([]string, error) {
	if agent == "sh" {
		if len(args) != 0 {
			return nil, errors.New(Usage)
		}
		return nil, nil
	}
	if agent != "claude" && agent != "codex" {
		return nil, errors.New(Usage)
	}
	if len(args) == 1 && (agent == "codex" && args[0] == "-V" || agent == "claude" && args[0] == "-v") {
		return []string{"--version"}, nil
	}
	if len(args) == 1 && slices.Contains([]string{"--version", "--help", "-h"}, args[0]) {
		return args, nil
	}
	var out, positional []string
	subcommand := ""
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if arg == "--" {
			positional = append(positional, args...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			// Never reinterpret a management command as a prompt to send
			// to a hosted model. A literal prompt can follow -- explicitly.
			management := subcommand == "" && managementCommand(agent, arg)
			nested := (subcommand == "exec" || subcommand == "e") && slices.Contains([]string{"resume", "fork", "review", "help"}, arg)
			if len(positional) == 0 && (management || nested) {
				return nil, errors.New("agent management commands are unavailable in Permit. Use -- before a literal prompt")
			}
			if agent == "codex" && len(positional) == 0 && subcommand == "" && (arg == "resume" || arg == "exec" || arg == "e") {
				subcommand = arg
				out = append(out, arg)
			} else {
				positional = append(positional, arg)
			}
			continue
		}
		key, value, inline := strings.Cut(arg, "=")
		switch {
		case key == "--model" || agent == "codex" && key == "-m" ||
			agent == "claude" && slices.Contains([]string{"--effort", "--output-format", "--name", "-n"}, key):
			if !inline && len(args) > 0 {
				value, args = args[0], args[1:]
			}
			if value == "" || strings.HasPrefix(value, "-") {
				return nil, errors.New("expected a value for " + key)
			}
			out = append(out, key, value)
		case agent == "claude" && (key == "--resume" || key == "-r"):
			out = append(out, key)
			if !inline && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
				value, args = args[0], args[1:]
			}
			if strings.HasPrefix(value, "-") || inline && value == "" {
				return nil, errors.New("invalid session name")
			}
			if value != "" {
				out = append(out, value)
			}
		case !inline && (key == "--help" || key == "-h" ||
			agent == "codex" && (key == "--no-alt-screen" || subcommand == "resume" && key == "--last" || key == "--json" && (subcommand == "exec" || subcommand == "e")) ||
			agent == "claude" && slices.Contains([]string{"--continue", "-c", "--print", "-p", "--verbose"}, key)):
			out = append(out, key)
		default:
			return nil, errors.New("unsupported agent option. Run permit local --help for supported flags. No agent started")
		}
	}
	if len(positional) > 1 && !(subcommand == "resume" && len(positional) == 2) {
		return nil, errors.New("quote the task as one argument. Run permit local --help")
	}
	if len(positional) > 0 {
		out = append(out, "--")
		out = append(out, positional...)
	}
	return out, nil
}

func managementCommand(agent, arg string) bool {
	if agent == "codex" {
		switch arg {
		case "agents", "review", "login", "logout", "mcp", "plugin", "app-server", "remote-control", "app", "completion", "update", "doctor", "sandbox", "debug", "queue", "archive", "delete", "migrate-rollouts", "migrate-nfs-db", "unarchive", "fork", "exec-server", "features", "help":
			return true
		}
	} else {
		switch arg {
		case "accept-program", "agents", "attach", "auth", "auto-mode", "doctor", "gateway", "install", "logs", "mcp", "plugin", "plugins", "purge", "respawn", "rm", "setup-token", "stop", "kill", "ultrareview", "update", "upgrade":
			return true
		}
	}
	return false
}
