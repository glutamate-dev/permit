package main

import (
	"context"
	"database/sql"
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
	"unicode/utf8"
)

type databaseGrant struct {
	MySQL                                *mysqlTarget `json:",omitempty"`
	Name                                 string
	Created                              time.Time
	AWS                                  scope
	Cluster, Database, DBUser, Namespace string
	Views                                views
}

func (g databaseGrant) targetName() string {
	if g.MySQL != nil && g.MySQL.Instance != "" {
		return g.MySQL.Instance
	}
	return g.Cluster
}

func (g databaseGrant) valid() bool {
	id := g.targetName()
	if g.AWS.validateLocal() != nil || g.AWS.RoleID == "" || g.AWS.Cluster != "" ||
		!clusterID.MatchString(id) || strings.Contains(id, "--") || strings.HasSuffix(id, "-") ||
		!identifier.MatchString(g.Database) || !g.Views.valid() {
		return false
	}
	if g.MySQL != nil {
		return g.validMySQL()
	}
	return g.DBUser == "" || identifier.MatchString(g.DBUser)
}

type databaseKind string

const (
	redshift databaseKind = "redshift"
	mysqlDB  databaseKind = "mysql"
)

func (k databaseKind) usage() string {
	if k == mysqlDB {
		return mysqlUsage
	}
	return redshiftUsage
}

func (g databaseGrant) kind() databaseKind {
	if g.MySQL != nil {
		return mysqlDB
	}
	return redshift
}

var clusterID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
var hostLabel = regexp.MustCompile(`^[a-z0-9]{1,63}$`)
var errDB = errors.New("Database read failed. Check host connectivity, IAM login, database grants, query types and timeout")
var errResult = errors.New("Database result exceeded bounds or contained unsupported data")
var grantName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)
var errGrant = errors.New("expected a private, valid database grant. Check the name and permissions")

func (k databaseKind) command(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 || slices.Contains([]string{"help", "--help", "-h"}, args[0]) {
		_, err := fmt.Fprintln(out, k.usage())
		return err
	}
	if args[0] == "query" || args[0] == "scope" {
		dir := clientDir()
		if dir == "" {
			return fmt.Errorf("Start a session with permit %s run NAME codex|claude|sh", k)
		}
		if len(args) != 1 {
			return usageError(fmt.Sprintf("Use permit %s scope or pipe SQL to permit %s query", k, k))
		}
		cmd := []string{string(k), args[0]}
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
	return k.host(home, cwd, args, out)
}

func (k databaseKind) host(home, cwd string, args []string, out io.Writer) error {
	if len(args) == 1 && args[0] == "list" {
		return k.listGrants(home, out)
	}
	if len(args) < 2 || !grantName.MatchString(args[1]) {
		return usageError(k.usage())
	}
	name := args[1]
	switch args[0] {
	case "save":
		s, err := launchScope(home, cwd)
		if err != nil {
			return err
		}
		if s.RoleID == "" {
			return errors.New("Database access requires an assumed role pin. Run permit setup with the intended profile")
		}
		g, err := k.parseGrant(name, s, args[2:])
		if err != nil {
			return err
		}
		b, err := openBroker(context.Background(), home, g.AWS, false)
		if err != nil {
			return err
		}
		if k == mysqlDB {
			target, err := g.resolveMySQL(b)
			if err != nil {
				return err
			}
			g.MySQL.ResourceID = target.ResourceID
		} else {
			target, err := g.resolve(b)
			if err != nil {
				return err
			}
			g.Namespace = target.ClusterNamespaceArn
		}
		if err = saveGrant(home, g); err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "Saved %s · run permit %s run %s sh to test a query\n", name, k, name)
		return err
	case "revoke":
		if len(args) != 2 {
			return usageError(k.usage())
		}
		if err := k.revokeGrant(home, name); err != nil {
			return err
		}
		_, err := fmt.Fprintln(out, "Revoked", name, "· already authorized queries may finish")
		return err
	case "show":
		if len(args) != 2 {
			return usageError(k.usage())
		}
		g, err := k.loadGrant(home, name)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(g)
	case "run":
		if len(args) < 3 {
			return usageError(k.usage())
		}
		forward, err := agentArgs(args[2], args[3:])
		if err != nil {
			return err
		}
		if err = checkWorkspace(home, cwd); err != nil {
			return err
		}
		g, err := k.loadGrant(home, name)
		if err != nil {
			return err
		}
		return runSession(home, cwd, args[2], forward, g.AWS, false, io.Discard, &g)
	}
	return usageError(k.usage())
}

func (k databaseKind) parseGrant(name string, s scope, args []string) (databaseGrant, error) {
	s.Cluster = ""
	g := databaseGrant{Name: name, Created: time.Now().UTC(), AWS: s, Views: views{}}
	f := flag.NewFlagSet(string(k), flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&g.Cluster, "cluster", "", "")
	f.StringVar(&g.Database, "database", "", "")
	f.StringVar(&g.DBUser, "db-user", "", "")
	relation := "view"
	if k == mysqlDB {
		g.MySQL = &mysqlTarget{}
		f.StringVar(&g.MySQL.Instance, "instance", "", "")
		relation = "table"
	}
	f.Func(relation, "", func(value string) error {
		name, cols, ok := strings.Cut(value, "=")
		if !ok || g.Views[name] != nil {
			return errGrant
		}
		g.Views[name] = strings.Split(cols, ",")
		return nil
	})
	if f.Parse(args) != nil || f.NArg() != 0 {
		return databaseGrant{}, usageError(k.usage())
	}
	if k == mysqlDB {
		tables := views{}
		for table, cols := range g.Views {
			if !identifier.MatchString(table) {
				return databaseGrant{}, usageError(k.usage())
			}
			tables[g.Database+"."+table] = cols
		}
		g.Views = tables
	}
	if !g.valid() {
		return databaseGrant{}, usageError(k.usage())
	}
	return g, nil
}

// Grants are independent of checkout discovery. Never replace a grant used
// elsewhere under the same name.
func (k databaseKind) grantPath(home, name string) (string, error) {
	dir := settingsDir(home)
	st, err := os.Lstat(dir)
	if !grantName.MatchString(name) || err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return "", errGrant
	}
	return filepath.Join(dir, string(k)+"-"+name+".json"), nil
}

func (k databaseKind) listGrants(home string, w io.Writer) error {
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
		name, ok := strings.CutPrefix(e.Name(), string(k)+"-")
		if !ok || !strings.HasSuffix(name, ".json") {
			continue
		}
		g, err := k.loadGrant(home, strings.TrimSuffix(name, ".json"))
		if err != nil {
			continue
		}
		if _, err = fmt.Fprintf(w, "%s · %s/%s · %s · …%s · %d relations\n", g.Name, g.targetName(), g.Database, g.AWS.Region, g.AWS.Account[8:], len(g.Views)); err != nil {
			return err
		}
	}
	return nil
}

func (k databaseKind) revokeGrant(home, name string) error {
	path, err := k.grantPath(home, name)
	if err != nil {
		return err
	}
	if _, err = k.loadGrant(home, name); err != nil {
		return err
	}
	return os.Remove(path)
}

func (g databaseGrant) pinned() bool {
	if !g.valid() || !grantName.MatchString(g.Name) || g.Created.IsZero() {
		return false
	}
	if g.MySQL != nil {
		return g.validResourceID(g.MySQL.ResourceID)
	}
	return g.validNamespace(g.Namespace)
}

func saveGrant(home string, g databaseGrant) error {
	path, err := g.kind().grantPath(home, g.Name)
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
		return fmt.Errorf("Grant already exists. Review it with permit %s show or choose a new name", g.kind())
	}
	return err
}

func (k databaseKind) loadGrant(home, name string) (databaseGrant, error) {
	path, err := k.grantPath(home, name)
	if err != nil {
		return databaseGrant{}, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return databaseGrant{}, errGrant
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return databaseGrant{}, errGrant
	}
	data, err := io.ReadAll(io.LimitReader(f, 65537))
	var g databaseGrant
	if err != nil || len(data) > 65536 || json.Unmarshal(data, &g) != nil || g.Name != name || g.kind() != k || !g.pinned() {
		return databaseGrant{}, errGrant
	}
	return g, nil
}

func (g databaseGrant) handler(ctx context.Context, home string, b broker) requestHandler {
	k := g.kind()
	return func(args []string, j *journal) ([]byte, error) {
		var statement string
		current, err := k.loadGrant(home, g.Name)
		switch {
		case err != nil || !reflect.DeepEqual(g, current) || b.scope != g.AWS:
			err = scopeError("Database grant revoked or changed. End this session")
		case slices.Equal(args, []string{string(k), "scope"}):
		case len(args) == 3 && args[0] == string(k) && args[1] == "query":
			if k == mysqlDB {
				statement, err = g.Views.compileSelect(args[2], g.Database)
			} else {
				statement, err = g.Views.compile(args[2])
			}
		default:
			err = policyError(fmt.Sprintf("This session only permits %s reads. Run permit %s help", k, k))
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
		if k == mysqlDB {
			return j.outcome(g.queryMySQL(ctx, b, statement))
		}
		return j.outcome(g.query(ctx, b, statement))
	}
}

func queryReadOnly(ctx context.Context, db *sql.DB, statement string, timeout time.Duration, commands ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, errDB
	}
	defer conn.Close()
	for _, setup := range commands {
		if _, err = conn.ExecContext(ctx, setup); err != nil {
			return nil, errDB
		}
	}
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, errDB
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, statement)
	if err != nil {
		return nil, errDB
	}
	defer rows.Close()
	return analyticsResult(rows)
}

const maxAnalyticsBytes = 256 << 10

// Text plus null preserves exact decimal and 64-bit values through JSON.
func analyticsResult(rows *sql.Rows) ([]byte, error) {
	cols, err := rows.Columns()
	if err != nil || len(cols) == 0 || len(cols) > 32 {
		return nil, errResult
	}
	out := struct {
		Columns   []string    `json:"columns"`
		Rows      [][]*string `json:"rows"`
		Truncated bool        `json:"_permitTruncated,omitempty"`
	}{Columns: cols, Rows: [][]*string{}}
	size := 0
	for rows.Next() {
		if len(out.Rows) == maxAnalyticsRows {
			out.Truncated = true
			break
		}
		values := make([]*string, len(cols))
		dest := make([]any, len(cols))
		for i := range values {
			dest[i] = &values[i]
		}
		if rows.Scan(dest...) != nil {
			return nil, errDB
		}
		for _, v := range values {
			if v == nil {
				continue
			}
			size += len(*v)
			if size > maxAnalyticsBytes || !utf8.ValidString(*v) {
				return nil, errResult
			}
		}
		out.Rows = append(out.Rows, values)
	}
	if rows.Close() != nil || rows.Err() != nil {
		return nil, errDB
	}
	data, err := json.Marshal(out)
	if err != nil || len(data) > maxAnalyticsBytes {
		return nil, errResult
	}
	return data, nil
}
