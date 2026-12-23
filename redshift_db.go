package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/lib/pq"
)

var (
	namespaceID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	dbLogin     = regexp.MustCompile(`^[A-Za-z0-9_:.@+=/-]{1,128}$`)
	errTarget   = errors.New("Redshift cluster, account or namespace did not match")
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

type warehouse struct {
	ClusterIdentifier, ClusterNamespaceArn string
	Endpoint                               struct {
		Address string
		Port    uint16
	}
}

// Resolve on the host. A cluster replaced under the same name must be
// reapproved. Only AWS-supplied regional endpoints can receive credentials.
func (g databaseGrant) resolve(b broker) (warehouse, error) {
	if g.MySQL != nil || !g.valid() || b.scope != g.AWS {
		return warehouse{}, errTarget
	}
	if _, err := b.verifyIdentity(); err != nil {
		return warehouse{}, err
	}
	raw, err := b.call("redshift", "describe-clusters", "--cluster-identifier", g.Cluster)
	if err != nil {
		return warehouse{}, err
	}
	var reply struct{ Clusters []warehouse }
	if json.Unmarshal(raw, &reply) != nil || len(reply.Clusters) != 1 {
		return warehouse{}, errTarget
	}
	w := reply.Clusters[0]
	host := strings.Split(w.Endpoint.Address, ".")
	if !g.validNamespace(w.ClusterNamespaceArn) || g.Namespace != "" && g.Namespace != w.ClusterNamespaceArn ||
		w.ClusterIdentifier != g.Cluster || w.Endpoint.Port == 0 || len(host) != 6 || host[0] != g.Cluster ||
		!hostLabel.MatchString(host[1]) || host[2] != g.AWS.Region || strings.Join(host[3:], ".") != "redshift.amazonaws.com" {
		return warehouse{}, errTarget
	}
	return w, nil
}

func (g databaseGrant) credentials(b broker, w warehouse) (pq.Config, error) {
	if g.Namespace == "" || g.Namespace != w.ClusterNamespaceArn {
		return pq.Config{}, errTarget
	}
	if _, err := b.verifyIdentity(); err != nil {
		return pq.Config{}, err
	}
	args := []string{"redshift", "get-cluster-credentials-with-iam", "--cluster-identifier", g.Cluster, "--db-name", g.Database, "--duration-seconds", "900"}
	if g.DBUser != "" {
		args[1] = "get-cluster-credentials"
		args = append(args, "--db-user", g.DBUser, "--no-auto-create")
	}
	raw, err := b.call(args...)
	if err != nil {
		return pq.Config{}, err
	}
	var login struct{ DbUser, DbPassword string }
	if json.Unmarshal(raw, &login) != nil || !dbLogin.MatchString(login.DbUser) || login.DbPassword == "" ||
		strings.ContainsRune(login.DbPassword, 0) || g.DBUser != "" && login.DbUser != "IAM:"+g.DBUser {
		return pq.Config{}, errors.New("Redshift returned an invalid temporary login")
	}
	// A constructed config avoids DSNs, PG* environment and service files.
	return pq.Config{Host: w.Endpoint.Address, Port: w.Endpoint.Port, Database: g.Database,
		User: login.DbUser, Password: login.DbPassword, SSLMode: pq.SSLModeVerifyFull,
		SSLSNI: true, SSLRootCert: "system", ConnectTimeout: 8 * time.Second, ClientEncoding: "UTF8"}, nil
}

func (g databaseGrant) query(ctx context.Context, b broker, statement string) ([]byte, error) {
	// The driver debug mode logs protocol contents to stderr.
	if os.Getenv("PQGO_DEBUG") == "1" {
		return nil, errors.New("Disable PQGO_DEBUG before using Redshift")
	}
	w, err := g.resolve(b)
	if err != nil {
		return nil, err
	}
	cfg, err := g.credentials(b, w)
	if err != nil {
		return nil, err
	}
	connector, err := pq.NewConnectorConfig(cfg)
	if err != nil {
		return nil, errDB
	}
	db := sql.OpenDB(connector)
	defer db.Close()
	return queryWarehouse(ctx, db, statement)
}

// One dedicated connection per read. Never return driver diagnostics, SQL,
// or credentials in an error. Apply both server and client deadlines.
func queryWarehouse(ctx context.Context, db *sql.DB, statement string) ([]byte, error) {
	return queryReadOnly(ctx, db, statement, 40*time.Second, "SET statement_timeout TO 30000", "SET search_path TO pg_catalog")
}

func (g databaseGrant) validNamespace(arn string) bool {
	prefix := "arn:aws:redshift:" + g.AWS.Region + ":" + g.AWS.Account + ":namespace:"
	ns, ok := strings.CutPrefix(arn, prefix)
	return ok && namespaceID.MatchString(ns)
}
