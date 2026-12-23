package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/glutamate-dev/permit/internal/cli"
	"github.com/glutamate-dev/permit/internal/policy"
)

func main() {
	args := os.Args[1:]
	if alias := filepath.Base(os.Args[0]); alias == "aws" || alias == "kubectl" || alias == "git" {
		args = append([]string{alias}, args...)
	}
	if err := cli.Run(args); err != nil {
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
