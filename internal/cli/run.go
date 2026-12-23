package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/glutamate-dev/permit/internal/cli/proxy"
	"github.com/glutamate-dev/permit/internal/container"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/observe"
	"github.com/glutamate-dev/permit/internal/session"
)

const Usage = ConsoleUsage + "\n" + session.Usage + "\n" + observe.Usage + "\n" + container.Usage

func Run(args []string) error {
	if len(args) == 0 && session.Interactive() && ipc.ClientDir() == "" {
		args = []string{"console"}
	}
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
		fmt.Println(Usage)
		return nil
	}
	switch args[0] {
	case "changes":
		return ChangesCommand(args[1:], os.Stdin, os.Stdout)
	case "kubectl":
		return KubeCommand(args[1:], os.Stdout)
	case "git":
		return GitCommand(args[1:], os.Stdout)
	case "redshift", "mysql":
		return DatabaseCommand(database.Kind(args[0]), args[1:], os.Stdin, os.Stdout)
	case "codex", "claude", "sh":
		return local(args)
	case "status":
		return status(args[1:], os.Stdout)
	case "rules":
		return Rules(args[1:], os.Stdout)
	case "explain":
		return Explain(args[1:], os.Stdout)
	case "setup", "console", "inspect", "doctor":
		return workspaceCommand(args, os.Stdout)
	case "policy":
		return policyTemplate(args[1:], os.Stdout)
	}
	if args[0] == "local" {
		return local(args[1:])
	}
	if args[0] == "aws" {
		return proxy.Client(ipc.ClientDir(), args[1:], os.Stdout)
	}
	if args[0] == "observe" {
		return observe.Run(args[1:], os.Stdout)
	}
	if args[0] == "shell-init" && len(args) >= 2 && args[1] == "--local" {
		if len(args) != 2 {
			return errors.New("usage: permit shell-init --local")
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		return session.ShellInit(os.Stdout, exe)
	}
	switch args[0] {
	case "_inside", "run", "shell-init":
		return container.Run(args)
	}
	return errors.New(Usage)
}
