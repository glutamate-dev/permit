package cli

import (
	"fmt"
	"io"
	"slices"

	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/cli/proxy"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/git"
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

func DatabaseCommand(k database.Kind, args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 || slices.Contains([]string{"help", "--help", "-h"}, args[0]) {
		_, err := fmt.Fprintln(out, k.Usage())
		return err
	}
	if args[0] == "query" || args[0] == "scope" {
		return proxy.Database(k, args, in, out)
	}
	home, cwd, err := session.LocalPaths()
	if err != nil {
		return err
	}
	return broker.DatabaseHost(k, home, cwd, args, out)
}

const kubeClientHelp = `Session commands
kubectl scope
kubectl get TYPE [NAME] [-n NS] [-o json]
kubectl describe TYPE NAME [-n NS]
kubectl logs POD [-c CONTAINER] [--tail=50] [--since=15m] [--previous] [-n NS]
Use pods, deployments, replicasets, daemonsets, statefulsets, jobs or cronjobs.
TYPE/NAME is also accepted. Results are filtered JSON, up to 100 objects.
Logs require an explicit grant. Maximum 100 lines, one hour and 16 KiB per request.
No follow, writes, exec, secrets, arbitrary paths or other namespaces.`

func KubeCommand(args []string, w io.Writer) error {
	dir := ipc.ClientDir()
	if len(args) == 0 || slices.Contains([]string{"help", "--help", "-h"}, args[0]) {
		if dir == "" {
			fmt.Fprintln(w, broker.KubeUsage)
		}
		_, err := fmt.Fprintln(w, kubeClientHelp)
		return err
	}
	if dir != "" {
		return proxy.SendRequest(dir, append([]string{"kubectl"}, args...), proxy.Presentation{}, w)
	}
	home, cwd, err := session.LocalPaths()
	if err != nil {
		return err
	}
	return broker.KubeHost(home, cwd, args, w)
}

func GitCommand(args []string, w io.Writer) error {
	if dir := ipc.ClientDir(); dir != "" {
		return proxy.GitClient(dir, args, w)
	}
	if len(args) == 0 || slices.Contains([]string{"help", "--help", "-h"}, args[0]) {
		_, err := fmt.Fprintf(w, "%s\n\n%s\n", git.Usage, git.ClientHelp)
		return err
	}
	home, cwd, err := session.LocalPaths()
	if err != nil {
		return err
	}
	return broker.GitHost(home, cwd, args, w)
}
