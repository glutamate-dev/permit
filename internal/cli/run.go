package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/glutamate-dev/permit/internal/cli/proxy"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/session"
)

const Usage = ConsoleUsage + "\n" + session.Usage

func Run(args []string) error {
	if len(args) == 0 && session.Interactive() && ipc.ClientDir() == "" {
		args = []string{"console"}
	}
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
		fmt.Println(Usage)
		return nil
	}
	switch args[0] {
	case "access":
		return Access(args[1:], os.Stdin, os.Stdout)
	case "changes":
		return ChangesCommand(args[1:], os.Stdin, os.Stdout)
	case "codex", "claude", "sh":
		return local(args)
	case "status":
		return status(args[1:], os.Stdout)
	case "reconcile":
		return reconcile(args[1:], os.Stdout, os.Stderr)
	case "plan":
		return planCommand(args[1:], os.Stdout, os.Stderr)
	case "apply":
		return applyCommand(args[1:], os.Stdout, os.Stderr)
	case "rules":
		return Rules(args[1:], os.Stdout)
	case "explain":
		return Explain(args[1:], os.Stdout)
	case "setup", "console", "inspect", "doctor":
		return workspaceCommand(args, os.Stdout)
	}
	if args[0] == "local" {
		return local(args[1:])
	}
	if args[0] == "aws" && ipc.ClientDir() == "" && !proxy.AWSHelpRequest(args[1:]) {
		return Direct(args[1:])
	}
	if args[0] == "aws" {
		return proxy.Client(ipc.ClientDir(), args[1:], os.Stdout)
	}
	if args[0] == "shell-init" {
		if len(args) != 2 || args[1] != "--local" && args[1] != "--aws" {
			return errors.New("usage: permit shell-init --local|--aws")
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if args[1] == "--aws" {
			if ipc.ClientDir() != "" {
				return nil // a session has its own client on PATH
			}
			home, _, err := session.LocalPaths()
			if err != nil {
				return err
			}
			return session.InstallWrapper(os.Stdout, home, exe)
		}
		return session.ShellInit(os.Stdout, exe)
	}
	return errors.New(Usage)
}
