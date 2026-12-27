package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/broker/internal/sqldb"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/policy"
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
		_, err = fmt.Fprintf(out, "Saved %s · switch it on with permit access on %s\n", name, k)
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
	}
	return policy.UsageError(k.Usage())
}

func (c call) readDatabase(t *audit.Trace, out *audit.Outcome) ([]byte, error) {
	g, q := *c.Database, *c.Query
	if q.Statement == "" {
		return json.Marshal(g.Views)
	}
	b, err := c.clients.awsFor(g.AWS)
	if err != nil {
		return nil, err
	}
	client := b.traced(t).connection()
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
		return sqldb.QueryMySQL(g, c.ctx, client, q.Statement, run)
	}
	return sqldb.Query(g, c.ctx, client, q.Statement, run)
}
