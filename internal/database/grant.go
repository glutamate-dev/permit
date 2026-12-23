package database

import (
	"flag"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/policy"
)

type Grant struct {
	MySQL                                *MySQLTarget `json:",omitempty"`
	Name                                 string
	Created                              time.Time
	AWS                                  aws.Scope
	Cluster, Database, DBUser, Namespace string
	Views                                Views
}

func (g Grant) TargetName() string {
	if g.MySQL != nil && g.MySQL.Instance != "" {
		return g.MySQL.Instance
	}
	return g.Cluster
}

func (g Grant) Valid() bool {
	id := g.TargetName()
	if g.AWS.ValidateLocal() != nil || g.AWS.RoleID == "" || g.AWS.Cluster != "" ||
		!clusterID.MatchString(id) || strings.Contains(id, "--") || strings.HasSuffix(id, "-") ||
		!identifier.MatchString(g.Database) || !g.Views.valid() {
		return false
	}
	if g.MySQL != nil {
		return g.validMySQL()
	}
	return g.DBUser == "" || identifier.MatchString(g.DBUser)
}

type Kind string

const (
	Redshift Kind = "redshift"
	MySQL    Kind = "mysql"
)

func (k Kind) Usage() string {
	if k == MySQL {
		return mysqlUsage
	}
	return redshiftUsage
}

func (g Grant) Kind() Kind {
	if g.MySQL != nil {
		return MySQL
	}
	return Redshift
}

var clusterID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

func (k Kind) ParseGrant(name string, s aws.Scope, args []string) (Grant, error) {
	// A named database grant borrows the pinned host identity. Metadata
	// reads, cluster filters and their exclusions belong to the checkout.
	s.Cluster, s.Preset, s.Deny = "", "", ""
	g := Grant{Name: name, AWS: s, Views: Views{}}
	f := flag.NewFlagSet(string(k), flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&g.Cluster, "cluster", "", "")
	f.StringVar(&g.Database, "database", "", "")
	f.StringVar(&g.DBUser, "db-user", "", "")
	relation := "view"
	if k == MySQL {
		g.MySQL = &MySQLTarget{}
		f.StringVar(&g.MySQL.Instance, "instance", "", "")
		relation = "table"
	}
	f.Func(relation, "", func(value string) error {
		name, cols, ok := strings.Cut(value, "=")
		if !ok || g.Views[name] != nil {
			return policy.ErrGrant
		}
		g.Views[name] = strings.Split(cols, ",")
		return nil
	})
	if f.Parse(args) != nil || f.NArg() != 0 {
		return Grant{}, policy.UsageError(k.Usage())
	}
	if k == MySQL {
		tables := Views{}
		for table, cols := range g.Views {
			if !identifier.MatchString(table) {
				return Grant{}, policy.UsageError(k.Usage())
			}
			tables[g.Database+"."+table] = cols
		}
		g.Views = tables
	}
	if !g.Valid() {
		return Grant{}, policy.UsageError(k.Usage())
	}
	return g, nil
}

func (g Grant) Pinned() bool {
	if !g.Valid() || !policy.GrantName.MatchString(g.Name) || g.Created.IsZero() {
		return false
	}
	if g.MySQL != nil {
		return g.ValidResourceID(g.MySQL.ResourceID)
	}
	return g.ValidNamespace(g.Namespace)
}
