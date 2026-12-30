package cli

import (
	"os"
	"os/exec"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
)

// readAWS handles aws for agents.
func readAWS(home string, args []string) error {
	if len(args) == 0 || args[len(args)-1] == "help" || slices.Equal(args, []string{"--version"}) {
		return helpAWS(home, args)
	}
	args, show, err := ParseOutput(args)
	if err != nil {
		return err
	}
	data, err := send(home, append([]string{"aws"}, fromEnvironment(args)...))
	if err != nil {
		return err
	}
	return show.Print(data, os.Stdout, os.Stderr)
}

// helpAWS starts the real CLI without a login. It can only describe itself.
func helpAWS(home string, args []string) error {
	path := session.Real(home, "aws")
	if path == "" {
		return policy.UsageError("The AWS CLI is not installed")
	}
	cmd := exec.Command(path, args...)
	cmd.Env = append(slices.DeleteFunc(os.Environ(), func(v string) bool { return strings.HasPrefix(v, "AWS_") }),
		"AWS_CONFIG_FILE=/dev/null", "AWS_SHARED_CREDENTIALS_FILE=/dev/null", "AWS_EC2_METADATA_DISABLED=true", "AWS_PAGER=cat", "MANPAGER=cat", "PAGER=cat")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

// fromEnvironment turns the usual variables into options, since the helper
// does not see them.
func fromEnvironment(args []string) []string {
	for _, o := range []struct {
		name string
		env  []string
	}{{"--profile", []string{"AWS_PROFILE", "AWS_DEFAULT_PROFILE"}}, {"--region", []string{"AWS_REGION", "AWS_DEFAULT_REGION"}}} {
		given := slices.ContainsFunc(args, func(a string) bool { return a == o.name || strings.HasPrefix(a, o.name+"=") })
		for _, name := range o.env {
			if value := os.Getenv(name); value != "" && !given {
				args, given = append([]string{o.name + "=" + value}, args...), true
			}
		}
	}
	return args
}

// withLogin handles each step separately. A flag on one command must never
// change which login is used for another.
func withLogin(args []string) []string {
	i := 1
	for i < len(args) && args[i] != "aws" && args[i] != "--" {
		if !strings.HasPrefix(args[i], "--") {
			return args // a settings request
		}
		if !strings.Contains(args[i], "=") {
			i++
		}
		i++
	}
	if i >= len(args) {
		return args
	}
	out := slices.Clone(args[:i])
	for i < len(args) {
		if args[i] == "--" {
			out = append(out, "--")
			i++
		}
		if i >= len(args) || args[i] != "aws" && args[i] != "edit-task" {
			return args
		}
		name := args[i]
		i++
		start := i
		for i < len(args) && args[i] != "--" {
			i++
		}
		command := args[start:i]
		if name == "aws" {
			parsed, _, err := ParseOutput(command)
			if err == nil {
				command = parsed
			}
		}
		out = append(append(out, name), fromEnvironment(command)...)
	}
	return out
}
