package database

import (
	"errors"
	"regexp"
	"strings"
)

var (
	namespaceID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	DbLogin     = regexp.MustCompile(`^[A-Za-z0-9_:.@+=/-]{1,128}$`)
	ErrTarget   = errors.New("Redshift cluster, account or namespace did not match")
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

func (g Grant) ValidNamespace(arn string) bool {
	prefix := "arn:aws:redshift:" + g.AWS.Region + ":" + g.AWS.Account + ":namespace:"
	ns, ok := strings.CutPrefix(arn, prefix)
	return ok && namespaceID.MatchString(ns)
}
