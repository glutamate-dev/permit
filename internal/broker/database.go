package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/broker/internal/sqldb"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
)

func DatabaseHost(k database.Kind, home, cwd string, args []string, out io.Writer) error {
	if len(args) == 1 && args[0] == "list" {
		return settings.ListDatabase(k, home, out)
	}
	if len(args) < 2 || !policy.GrantName.MatchString(args[1]) {
		return policy.UsageError(k.Usage())
	}
	name := args[1]
	switch args[0] {
	case "save":
		s, err := settings.LaunchScope(home, cwd)
		if err != nil {
			return err
		}
		if s.RoleID == "" {
			return errors.New("Database access requires an assumed role pin. Run permit setup with the intended profile")
		}
		g, err := k.ParseGrant(name, s, args[2:])
		if err != nil {
			return err
		}
		b, err := openAWS(context.Background(), home, g.AWS)
		if err != nil {
			return err
		}
		if k == database.MySQL {
			target, err := sqldb.ResolveMySQL(g, b.connection())
			if err != nil {
				return err
			}
			g.MySQL.ResourceID = target.ResourceID
		} else {
			target, err := sqldb.Resolve(g, b.connection())
			if err != nil {
				return err
			}
			g.Namespace = target.ClusterNamespaceArn
		}
		g.Created = time.Now().UTC()
		if err = settings.SaveDatabase(home, g); err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "Saved %s · run permit %s run %s sh to test a query\n", name, k, name)
		return err
	case "revoke":
		if len(args) != 2 {
			return policy.UsageError(k.Usage())
		}
		if err := settings.RevokeDatabase(k, home, name); err != nil {
			return err
		}
		_, err := fmt.Fprintln(out, "Revoked", name, "· already authorized queries may finish")
		return err
	case "show":
		if len(args) != 2 {
			return policy.UsageError(k.Usage())
		}
		g, err := settings.LoadDatabase(k, home, name)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(g)
	case "run":
		if len(args) < 3 {
			return policy.UsageError(k.Usage())
		}
		forward, err := session.AgentArgs(args[2], args[3:])
		if err != nil {
			return err
		}
		if err = session.CheckWorkspace(home, cwd); err != nil {
			return err
		}
		g, err := settings.LoadDatabase(k, home, name)
		if err != nil {
			return err
		}
		return RunSession(home, cwd, args[2], forward, g.AWS, io.Discard, &g)
	}
	return policy.UsageError(k.Usage())
}

func databaseHandler(g database.Grant, ctx context.Context, home string, b AWS) requestHandler {
	return (binding{home: home, ctx: ctx, aws: &b, grants: access.Grants{Database: &g}}).handle
}

func (b binding) readDatabase(q database.Query, t *audit.Trace, out *audit.Outcome) ([]byte, error) {
	g := *b.grants.Database
	if q.Statement == "" {
		return json.Marshal(g.Views)
	}
	client := b.aws.traced(t).connection()
	var data []byte
	run := func(query func() ([]byte, error)) ([]byte, error) {
		err := t.Call(string(g.Kind())+" select", func() error {
			var err error
			data, err = query()
			return err
		})
		if err != nil {
			return nil, err
		}
		var summary struct {
			Truncated bool `json:"_permitTruncated"`
		}
		if json.Unmarshal(data, &summary) == nil {
			out.Partial = summary.Truncated
		}
		return data, nil
	}
	if g.Kind() == database.MySQL {
		return sqldb.QueryMySQL(g, b.ctx, client, q.Statement, run)
	}
	return sqldb.Query(g, b.ctx, client, q.Statement, run)
}
