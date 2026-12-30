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
	err := cli.Run(filepath.Base(os.Args[0]), os.Args[1:])
	if err == nil {
		return
	}
	var code cli.Exit
	if errors.As(err, &code) {
		os.Exit(int(code))
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		os.Exit(exit.ExitCode())
	}
	fmt.Fprintln(os.Stderr, err)
	switch policy.Code(err) {
	case "usage":
		os.Exit(2)
	case "refused":
		os.Exit(3)
	}
	os.Exit(1)
}
