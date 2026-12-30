package cli

import (
	"fmt"
	"io"
	"slices"

	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/cli/proxy"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/session"
)

func ChangesCommand(args []string, in io.Reader, out io.Writer) error {
	dir := ipc.ClientDir()
	if len(args) == 0 || slices.Contains([]string{"help", "--help", "-h"}, args[0]) {
		if dir == "" {
			fmt.Fprintf(out, "%s\n\n", broker.ChangeUsage)
		}
		_, err := fmt.Fprintln(out, changes.ProposalHelp)
		return err
	}
	if dir != "" {
		return proxy.Changes(args, in, out)
	}
	home, cwd, err := session.LocalPaths()
	if err != nil {
		return err
	}
	return broker.ChangesHost(home, cwd, args, in, out)
}
