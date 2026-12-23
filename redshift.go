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
	"strings"
	"syscall"
	"time"
)

const redshiftUsage = `On the host, save once from a checkout with a pinned AWS role:
  permit redshift save NAME --cluster ID --database DB [--db-user USER] --view schema.view=col1,col2
  permit redshift list
  permit redshift show NAME
  permit redshift revoke NAME
  permit redshift run NAME codex|claude|sh [agent options] [task]
Repeat --view to approve additional relations. Only approve trusted data safe for the model.
Saving checks STS and the cluster. Run explicitly by name from any checkout.

Inside a Redshift session:
  permit redshift scope
  echo 'SELECT country, count(*) FROM reports.orders GROUP BY 1 ORDER BY 2 DESC LIMIT 10' | permit redshift query
Use stdin for SQL. One view per SELECT. Named columns, DISTINCT, AS,
count/min/max/sum/avg, date_trunc('day', ts), WHERE comparisons to
simple literals or IS [NOT] NULL joined by AND, GROUP BY and ORDER BY
output names or positions. Up to 100 rows, 32 columns and 256 KiB. No joins or writes.`

var grantName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)
var errGrant = errors.New("expected a private, valid Redshift grant. Run permit redshift help")

func redshiftCommand(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 || slices.Contains([]string{"help", "--help", "-h"}, args[0]) {
		_, err := fmt.Fprintln(out, redshiftUsage)
		return err
	}
	if args[0] == "query" || args[0] == "scope" {
		dir := clientDir()
		if dir == "" {
			return errors.New("Start a Redshift session with permit redshift run NAME codex|claude|sh")
		}
		if len(args) != 1 {
			return usageError("Use permit redshift scope or pipe SQL to permit redshift query")
		}
		cmd := []string{"redshift", args[0]}
		if args[0] == "query" {
			raw, err := io.ReadAll(io.LimitReader(in, maxSQL+1))
			if err != nil || len(raw) > maxSQL || len(raw) == 0 {
				return usageError("Expected 1–4096 bytes of SQL on stdin")
			}
			cmd = append(cmd, string(raw))
		}
		return sendRequest(dir, cmd, presentation{}, out)
	}
	home, cwd, err := localPaths()
	if err != nil {
		return err
	}
	return redshiftHost(home, cwd, args, out)
}

func redshiftHost(home, cwd string, args []string, out io.Writer) error {
	if len(args) == 1 && args[0] == "list" {
		return listGrants(home, out)
	}
	if len(args) < 2 || !grantName.MatchString(args[1]) {
		return usageError(redshiftUsage)
	}
	name := args[1]
	switch args[0] {
	case "save":
		s, err := launchScope(home, cwd)
		if err != nil {
			return err
		}
		if s.RoleID == "" {
			return errors.New("Redshift requires an assumed role pin. Run permit setup with the intended profile")
		}
		g, err := parseGrant(name, s, args[2:])
		if err != nil {
			return err
		}
		b, err := openBroker(context.Background(), home, g.AWS, false)
		if err != nil {
			return err
		}
		target, err := g.resolve(b)
		if err != nil {
			return err
		}
		g.Namespace = target.ClusterNamespaceArn
		if err = saveGrant(home, g); err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "Saved %s · run permit redshift run %s sh to test a query\n", name, name)
		return err
	case "revoke":
		if len(args) != 2 {
			return usageError(redshiftUsage)
		}
		if err := revokeGrant(home, name); err != nil {
			return err
		}
		_, err := fmt.Fprintln(out, "Revoked", name, "· already authorized queries may finish")
		return err
	case "show":
		if len(args) != 2 {
			return usageError(redshiftUsage)
		}
		g, err := loadGrant(home, name)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(g)
	case "run":
		if len(args) < 3 {
			return usageError(redshiftUsage)
		}
		forward, err := agentArgs(args[2], args[3:])
		if err != nil {
			return err
		}
		if err = checkWorkspace(home, cwd); err != nil {
			return err
		}
		g, err := loadGrant(home, name)
		if err != nil {
			return err
		}
		return runSession(home, cwd, args[2], forward, g.AWS, false, io.Discard, &g)
	}
	return usageError(redshiftUsage)
}

func parseGrant(name string, s scope, args []string) (redshiftGrant, error) {
	s.Cluster = ""
	g := redshiftGrant{Name: name, Created: time.Now().UTC(), AWS: s, Views: views{}}
	f := flag.NewFlagSet("redshift", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&g.Cluster, "cluster", "", "")
	f.StringVar(&g.Database, "database", "", "")
	f.StringVar(&g.DBUser, "db-user", "", "")
	f.Func("view", "", func(value string) error {
		name, cols, ok := strings.Cut(value, "=")
		if !ok || g.Views[name] != nil {
			return errGrant
		}
		g.Views[name] = strings.Split(cols, ",")
		return nil
	})
	if f.Parse(args) != nil || f.NArg() != 0 || !g.valid() {
		return redshiftGrant{}, usageError(redshiftUsage)
	}
	return g, nil
}

// Grants are independent of checkout discovery. Never replace a grant used
// elsewhere under the same name.
func grantPath(home, name string) (string, error) {
	dir := settingsDir(home)
	st, err := os.Lstat(dir)
	if !grantName.MatchString(name) || err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return "", errGrant
	}
	return filepath.Join(dir, "redshift-"+name+".json"), nil
}

func listGrants(home string, w io.Writer) error {
	dir := settingsDir(home)
	st, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return errGrant
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return errGrant
	}
	for _, e := range entries {
		name, ok := strings.CutPrefix(e.Name(), "redshift-")
		if !ok || !strings.HasSuffix(name, ".json") {
			continue
		}
		g, err := loadGrant(home, strings.TrimSuffix(name, ".json"))
		if err != nil {
			continue
		}
		if _, err = fmt.Fprintf(w, "%s · %s/%s · %s · …%s · %d views\n", g.Name, g.Cluster, g.Database, g.AWS.Region, g.AWS.Account[8:], len(g.Views)); err != nil {
			return err
		}
	}
	return nil
}

func revokeGrant(home, name string) error {
	path, err := grantPath(home, name)
	if err != nil {
		return err
	}
	if _, err = loadGrant(home, name); err != nil {
		return err
	}
	return os.Remove(path)
}

func (g redshiftGrant) validNamespace(arn string) bool {
	prefix := "arn:aws:redshift:" + g.AWS.Region + ":" + g.AWS.Account + ":namespace:"
	ns, ok := strings.CutPrefix(arn, prefix)
	return ok && namespaceID.MatchString(ns)
}

func (g redshiftGrant) pinned() bool {
	return g.valid() && grantName.MatchString(g.Name) && !g.Created.IsZero() && g.validNamespace(g.Namespace)
}

func saveGrant(home string, g redshiftGrant) error {
	path, err := grantPath(home, g.Name)
	if err != nil || !g.pinned() {
		return errGrant
	}
	data, err := json.Marshal(g)
	if err != nil || len(data) > 65536 {
		return errGrant
	}
	tmp, err := os.CreateTemp(settingsDir(home), "grant-")
	if err != nil {
		return errGrant
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if tmp.Close() != nil || err != nil {
		return errGrant
	}
	if err = os.Link(tmp.Name(), path); errors.Is(err, os.ErrExist) {
		return errors.New("Redshift grant already exists. Review it with permit redshift show or choose a new name")
	}
	return err
}

func loadGrant(home, name string) (redshiftGrant, error) {
	path, err := grantPath(home, name)
	if err != nil {
		return redshiftGrant{}, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return redshiftGrant{}, errGrant
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return redshiftGrant{}, errGrant
	}
	data, err := io.ReadAll(io.LimitReader(f, 65537))
	var g redshiftGrant
	if err != nil || len(data) > 65536 || json.Unmarshal(data, &g) != nil || g.Name != name || !g.pinned() {
		return redshiftGrant{}, errGrant
	}
	return g, nil
}

func (g redshiftGrant) handler(ctx context.Context, home string, b broker) requestHandler {
	return func(args []string, j *journal) ([]byte, error) {
		var statement string
		current, err := loadGrant(home, g.Name)
		switch {
		case err != nil || !reflect.DeepEqual(g, current) || b.scope != g.AWS:
			err = scopeError("Redshift grant revoked or changed. End this session")
		case slices.Equal(args, []string{"redshift", "scope"}):
		case len(args) == 3 && args[0] == "redshift" && args[1] == "query":
			statement, err = g.Views.compile(args[2])
		default:
			err = policyError("Redshift only. Run permit redshift help")
		}
		if recordErr := j.decision(args, err); recordErr != nil {
			return nil, recordErr
		}
		if err != nil {
			return nil, err
		}
		if statement == "" {
			return j.outcome(json.Marshal(g.Views))
		}
		return j.outcome(g.query(ctx, b, statement))
	}
}
