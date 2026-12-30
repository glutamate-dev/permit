package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/glutamate-dev/permit/internal/cli"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
)

func main() {
	args := os.Args[1:]
	run := cli.Run
	if alias := filepath.Base(os.Args[0]); alias == "aws" {
		if ipc.ClientDir() == "" {
			run = cli.Direct
		} else {
			args = append([]string{alias}, args...)
		}
	}
	if err := run(args); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			os.Exit(exit.ExitCode())
		}
		if _, reported := err.(cli.ExplainedError); !reported {
			fmt.Fprintln(os.Stderr, err)
		}
		switch policy.Code(err) {
		case "usage":
			os.Exit(2)
		case "scope", "policy":
			os.Exit(3)
		}
		os.Exit(1)
	}
}
