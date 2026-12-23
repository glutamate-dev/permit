package database

import (
	"errors"
	"regexp"
	"slices"
	"strings"
)

const mysqlUsage = `On the host, save once from a checkout with a pinned AWS role:
  permit mysql save NAME --instance ID --database DB --db-user USER --table table=col1,col2
  permit mysql save NAME --cluster ID --database DB --db-user USER --table table=col1,col2
  permit mysql list
  permit mysql show NAME
  permit mysql revoke NAME
  permit mysql run NAME codex|claude|sh [agent options] [task]
Use --instance for RDS MySQL or --cluster for the Aurora MySQL reader endpoint.
Repeat --table to approve more relations. Each selected column may reach the model.

Inside a MySQL session:
  permit mysql scope
  echo 'SELECT id, status FROM orders WHERE id = 42' | permit mysql query
Use stdin for SQL. One table per SELECT. Named columns, DISTINCT, AS,
count/min/max/sum/avg, date(ts), WHERE comparisons to simple literals or
IN, LIKE or IS [NOT] NULL joined by AND, GROUP BY and ORDER BY output names or positions.
Up to 100 rows, 32 columns and 256 KiB. No joins or writes.`

type MySQLTarget struct {
	Instance   string `json:",omitempty"`
	ResourceID string
}

var (
	mysqlUser = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,31}$`)
	rdsID     = regexp.MustCompile(`^[A-Z0-9]{1,64}$`)
	ErrRDS    = errors.New("Expected the approved RDS MySQL instance or Aurora MySQL cluster with IAM authentication enabled")
	ErrToken  = errors.New("Unable to obtain a temporary MySQL login for the approved endpoint")
)

func (g Grant) validMySQL() bool {
	if (g.MySQL.Instance == "") == (g.Cluster == "") || g.Namespace != "" || !mysqlUser.MatchString(g.DBUser) ||
		slices.Contains([]string{"mysql", "information_schema", "performance_schema", "sys"}, g.Database) {
		return false
	}
	for path := range g.Views {
		if !strings.HasPrefix(path, g.Database+".") {
			return false
		}
	}
	return true
}

func (g Grant) ValidResourceID(id string) bool {
	prefix := "db-"
	if g.Cluster != "" {
		prefix = "cluster-"
	}
	s, ok := strings.CutPrefix(id, prefix)
	return ok && rdsID.MatchString(s)
}
