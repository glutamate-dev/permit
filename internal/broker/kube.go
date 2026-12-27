package broker

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/broker/internal/kubectl"
	"github.com/glutamate-dev/permit/internal/kube"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
)

const KubeUsage = `Host commands
  permit kubectl save NAME --namespace NS [--context CONTEXT] [--logs]
  permit kubectl list
  permit kubectl show NAME
  permit kubectl revoke NAME
  permit access on kube [--grant NAME]
  permit access on kube.logs
Omitting --context selects the current trusted kubeconfig context at save time.
--logs permits raw log content from any container in that namespace. Logs may contain secrets.`

func KubeHost(home, cwd string, args []string, w io.Writer) error {
	if len(args) == 1 && args[0] == "list" {
		names, err := settings.GrantNames(home, "kubectl")
		if err != nil {
			return err
		}
		for _, name := range names {
			if g, err := settings.LoadKube(home, name); err == nil {
				if _, err = fmt.Fprintf(w, "%s · %s · namespace %s · logs %t\n", name, g.Context, g.Namespace, g.Logs); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if len(args) < 2 || !policy.GrantName.MatchString(args[1]) {
		return policy.UsageError(KubeUsage)
	}
	name := args[1]
	if args[0] == "save" {
		g := kube.Grant{Name: name, Created: time.Now().UTC()}
		f := flag.NewFlagSet("kubectl", flag.ContinueOnError)
		f.SetOutput(io.Discard)
		f.Func("context", "", func(s string) error {
			if g.Context != "" || !kube.ContextName.MatchString(s) {
				return kube.ErrConfig
			}
			g.Context = s
			return nil
		})
		f.Func("namespace", "", func(s string) error {
			if g.Namespace != "" || !kube.Label.MatchString(s) {
				return kube.ErrConfig
			}
			g.Namespace = s
			return nil
		})
		f.BoolVar(&g.Logs, "logs", false, "")
		if f.Parse(args[2:]) != nil || f.NArg() != 0 || g.Namespace == "" {
			return policy.UsageError(KubeUsage)
		}
		g.ConfigFiles = filepath.SplitList(os.Getenv("KUBECONFIG"))
		if len(g.ConfigFiles) == 0 {
			g.ConfigFiles = []string{filepath.Join(home, ".kube", "config")}
		}
		k, err := kubectl.Open(context.Background(), home, cwd, g)
		if err != nil {
			return err
		}
		g = k.Grant
		if err = settings.SaveKube(home, g); err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "Saved %s · %s · namespace %s · logs %t · switch it on with permit access on kube\n", name, g.Context, g.Namespace, g.Logs)
		return err
	}
	if len(args) != 2 || args[0] != "show" && args[0] != "revoke" {
		return policy.UsageError(KubeUsage)
	}
	g, err := settings.LoadKube(home, name)
	if err != nil && !(args[0] == "revoke" && errors.Is(err, settings.ErrChanged)) {
		return err
	}
	switch args[0] {
	case "show":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(g)
	case "revoke":
		path, err := settings.GrantFile(home, "kubectl", name)
		if err != nil {
			return err
		}
		if err = os.Remove(path); err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, "Revoked", name, "· already authorized reads may finish")
		return err
	}
	return policy.UsageError(KubeUsage)
}

func (c call) readKube(t *audit.Trace, out *audit.Outcome) ([]byte, error) {
	g, req := *c.grants.Kubernetes, *c.Kube
	if req.Path == "" {
		_, logs := c.rules.Lookup("kube.logs")
		return json.Marshal(map[string]any{"namespace": g.Namespace, "logs": logs})
	}
	k, err := c.clients.kubeFor(g)
	if err != nil {
		return nil, err
	}
	var raw []byte
	name := "kube get"
	if req.Name == "" {
		name = "kube list"
	} else if req.Tail > 0 {
		name = "kube logs"
	}
	err = t.Call(name, func() error {
		var err error
		raw, err = k.Read(c.ctx, req.Path)
		return err
	})
	if err != nil {
		return nil, err
	}
	data, err := req.Project(raw)
	if err != nil {
		return nil, err
	}
	out.Returned = req.Returned(data)
	var info struct {
		Truncated bool `json:"_permitTruncated"`
	}
	if json.Unmarshal(data, &info) == nil {
		out.Partial = info.Truncated
	}
	return data, nil
}
