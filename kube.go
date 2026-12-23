package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"time"
)

const kubeUsage = `Host commands
  permit kubectl save NAME --namespace NS [--context CONTEXT] [--logs]
  permit kubectl list
  permit kubectl show NAME
  permit kubectl run NAME codex|claude|sh [agent options] [task]
  permit kubectl revoke NAME
Omitting --context selects the current trusted kubeconfig context at save time.
--logs permits raw log content from any container in that namespace. Logs may contain secrets.`

const kubeClientHelp = `Session commands
kubectl scope
kubectl get TYPE [NAME] [-n NS] [-o json]
kubectl describe TYPE NAME [-n NS]
kubectl logs POD [-c CONTAINER] [--tail=50] [--since=15m] [--previous] [-n NS]
Use pods, deployments, replicasets, daemonsets, statefulsets, jobs or cronjobs.
TYPE/NAME is also accepted. Results are filtered JSON, up to 100 objects.
Logs require an explicit grant. Maximum 100 lines, one hour and 16 KiB per request.
No follow, writes, exec, secrets, arbitrary paths or other namespaces.`

var kubeContextName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.:@/+\-]{0,255}$`)
var kubeDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

type kubeGrant struct {
	Name        string
	Created     time.Time
	Context     string
	Namespace   string
	Logs        bool
	ConfigFiles []string
	Fingerprint string
}

func (g kubeGrant) valid() bool {
	if !grantName.MatchString(g.Name) || g.Created.IsZero() || !kubeContextName.MatchString(g.Context) || !kubeLabel.MatchString(g.Namespace) || !kubeDigest.MatchString(g.Fingerprint) || len(g.ConfigFiles) == 0 {
		return false
	}
	for _, path := range g.ConfigFiles {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(filepath.SplitList(path)) != 1 {
			return false
		}
	}
	return true
}

func loadKube(home, name string) (kubeGrant, error) {
	var g kubeGrant
	if readGrant(home, "kubectl", name, &g) != nil || g.Name != name || !g.valid() {
		return kubeGrant{}, errGrant
	}
	return g, nil
}

func kubeCommand(args []string, w io.Writer) error {
	dir := clientDir()
	if len(args) == 0 || slices.Contains([]string{"help", "--help", "-h"}, args[0]) {
		if dir == "" {
			fmt.Fprintln(w, kubeUsage)
		}
		_, err := fmt.Fprintln(w, kubeClientHelp)
		return err
	}
	if dir != "" {
		return sendRequest(dir, append([]string{"kubectl"}, args...), presentation{}, w)
	}
	home, cwd, err := localPaths()
	if err != nil {
		return err
	}
	return kubeHost(home, cwd, args, w)
}

func kubeHost(home, cwd string, args []string, w io.Writer) error {
	if len(args) == 1 && args[0] == "list" {
		names, err := grantNames(home, "kubectl")
		if err != nil {
			return err
		}
		for _, name := range names {
			if g, err := loadKube(home, name); err == nil {
				if _, err = fmt.Fprintf(w, "%s · %s · namespace %s · logs %t\n", name, g.Context, g.Namespace, g.Logs); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if len(args) < 2 || !grantName.MatchString(args[1]) {
		return usageError(kubeUsage)
	}
	name := args[1]
	if args[0] == "save" {
		g := kubeGrant{Name: name, Created: time.Now().UTC()}
		f := flag.NewFlagSet("kubectl", flag.ContinueOnError)
		f.SetOutput(io.Discard)
		f.Func("context", "", func(s string) error {
			if g.Context != "" || !kubeContextName.MatchString(s) {
				return errKubeConfig
			}
			g.Context = s
			return nil
		})
		f.Func("namespace", "", func(s string) error {
			if g.Namespace != "" || !kubeLabel.MatchString(s) {
				return errKubeConfig
			}
			g.Namespace = s
			return nil
		})
		f.BoolVar(&g.Logs, "logs", false, "")
		if f.Parse(args[2:]) != nil || f.NArg() != 0 || g.Namespace == "" {
			return usageError(kubeUsage)
		}
		g.ConfigFiles = filepath.SplitList(os.Getenv("KUBECONFIG"))
		if len(g.ConfigFiles) == 0 {
			g.ConfigFiles = []string{filepath.Join(home, ".kube", "config")}
		}
		k, err := openKube(context.Background(), home, cwd, g)
		if err != nil {
			return err
		}
		g = k.grant
		if err = writeGrant(home, "kubectl", name, g); err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "Saved %s · %s · namespace %s · logs %t · try permit kubectl run %s sh\n", name, g.Context, g.Namespace, g.Logs, name)
		return err
	}
	if args[0] != "run" && (len(args) != 2 || args[0] != "show" && args[0] != "revoke") {
		return usageError(kubeUsage)
	}
	g, err := loadKube(home, name)
	if err != nil {
		return err
	}
	switch args[0] {
	case "show":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(g)
	case "revoke":
		path, err := grantFile(home, "kubectl", name)
		if err != nil {
			return err
		}
		if err = os.Remove(path); err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, "Revoked", name, "· already authorized reads may finish")
		return err
	}
	if len(args) < 3 {
		return usageError(kubeUsage)
	}
	forward, err := agentArgs(args[2], args[3:])
	if err != nil {
		return err
	}
	if err = checkWorkspace(home, cwd); err != nil {
		return err
	}
	return launchKube(home, cwd, args[2], forward, g)
}

func launchKube(home, cwd, agent string, forward []string, g kubeGrant) (result error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	k, err := openKube(ctx, home, cwd, g)
	if err != nil {
		return err
	}
	j, err := openSessionJournal(home, cwd, sessionInfo{Agent: agent, Provider: "kubectl"})
	if err != nil {
		return err
	}
	defer func() {
		if err := j.close(result != nil); err != nil {
			result = err
		}
	}()
	mode := sessionOptions{kube: k, banner: fmt.Sprintf("Permit · kubectl · %s · namespace %s · logs %t · kubectl help\n", g.Context, g.Namespace, g.Logs)}
	return runMediated(ctx, cancel, home, cwd, agent, forward, mode, k.handler(ctx), io.Discard, j)
}

type kubeSession struct {
	grant     kubeGrant
	home      string
	protected []string
	read      func(context.Context, string) ([]byte, error)
	patch     func(context.Context, string, []byte) ([]byte, error)
}

func (k *kubeSession) current() bool {
	current, err := loadKube(k.home, k.grant.Name)
	return err == nil && reflect.DeepEqual(k.grant, current)
}

func (k *kubeSession) handler(ctx context.Context) requestHandler {
	return func(args []string, j *journal) ([]byte, error) {
		g := k.grant
		var req kubeRequest
		var err error
		if !k.current() {
			err = scopeError("Kubernetes grant revoked or changed. End this session")
		} else {
			req, err = g.parse(args)
		}
		if writeErr := j.decision(args, err); writeErr != nil {
			return nil, writeErr
		}
		if err != nil {
			return nil, err
		}
		if req.path == "" {
			return j.outcome(json.Marshal(map[string]any{"namespace": g.Namespace, "logs": g.Logs}))
		}
		raw, err := k.read(ctx, req.path)
		if err != nil {
			return j.outcome(nil, err)
		}
		return j.outcome(req.project(raw))
	}
}

var errKubeConfig = errors.New("Check the trusted kubeconfig, HTTPS cluster and named user. Use absolute config paths outside the workspace")
