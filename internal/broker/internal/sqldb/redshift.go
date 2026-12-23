package sqldb

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/database"
)

type warehouse struct {
	ClusterIdentifier, ClusterNamespaceArn string
	Endpoint                               struct {
		Address string
		Port    uint16
	}
}

// Resolve on the host. A cluster replaced under the same name must be
// reapproved. Only AWS-supplied regional endpoints can receive credentials.
func Resolve(g database.Grant, b awscli.Client) (warehouse, error) {
	if g.MySQL != nil || !g.Valid() || b.Scope != g.AWS {
		return warehouse{}, database.ErrTarget
	}
	if _, err := b.VerifyIdentity(); err != nil {
		return warehouse{}, err
	}
	raw, err := b.Call("redshift", "describe-clusters", "--cluster-identifier", g.Cluster)
	if err != nil {
		return warehouse{}, err
	}
	var reply struct{ Clusters []warehouse }
	if json.Unmarshal(raw, &reply) != nil || len(reply.Clusters) != 1 {
		return warehouse{}, database.ErrTarget
	}
	w := reply.Clusters[0]
	host := strings.Split(w.Endpoint.Address, ".")
	if !g.ValidNamespace(w.ClusterNamespaceArn) || g.Namespace != "" && g.Namespace != w.ClusterNamespaceArn ||
		w.ClusterIdentifier != g.Cluster || w.Endpoint.Port == 0 || len(host) != 6 || host[0] != g.Cluster ||
		!hostLabel.MatchString(host[1]) || host[2] != g.AWS.Region || strings.Join(host[3:], ".") != "redshift.amazonaws.com" {
		return warehouse{}, database.ErrTarget
	}
	return w, nil
}

func Credentials(g database.Grant, b awscli.Client, w warehouse) (pq.Config, error) {
	if g.Namespace == "" || g.Namespace != w.ClusterNamespaceArn {
		return pq.Config{}, database.ErrTarget
	}
	if _, err := b.VerifyIdentity(); err != nil {
		return pq.Config{}, err
	}
	args := []string{"redshift", "get-cluster-credentials-with-iam", "--cluster-identifier", g.Cluster, "--db-name", g.Database, "--duration-seconds", "900"}
	if g.DBUser != "" {
		args[1] = "get-cluster-credentials"
		args = append(args, "--db-user", g.DBUser, "--no-auto-create")
	}
	raw, err := b.Call(args...)
	if err != nil {
		return pq.Config{}, err
	}
	var login struct{ DbUser, DbPassword string }
	if json.Unmarshal(raw, &login) != nil || !database.DbLogin.MatchString(login.DbUser) || login.DbPassword == "" ||
		strings.ContainsRune(login.DbPassword, 0) || g.DBUser != "" && login.DbUser != "IAM:"+g.DBUser {
		return pq.Config{}, errors.New("Redshift returned an invalid temporary login")
	}
	// A constructed config avoids DSNs, PG* environment and service files.
	return pq.Config{Host: w.Endpoint.Address, Port: w.Endpoint.Port, Database: g.Database,
		User: login.DbUser, Password: login.DbPassword, SSLMode: pq.SSLModeVerifyFull,
		SSLSNI: true, SSLRootCert: "system", ConnectTimeout: 8 * time.Second, ClientEncoding: "UTF8"}, nil
}

func Query(g database.Grant, ctx context.Context, b awscli.Client, statement string, run func(func() ([]byte, error)) ([]byte, error)) ([]byte, error) {
	// The driver debug mode logs protocol contents to stderr.
	if os.Getenv("PQGO_DEBUG") == "1" {
		return nil, errors.New("Disable PQGO_DEBUG before using Redshift")
	}
	w, err := Resolve(g, b)
	if err != nil {
		return nil, err
	}
	cfg, err := Credentials(g, b, w)
	if err != nil {
		return nil, err
	}
	connector, err := pq.NewConnectorConfig(cfg)
	if err != nil {
		return nil, ErrDB
	}
	db := sql.OpenDB(connector)
	defer db.Close()
	return run(func() ([]byte, error) { return QueryWarehouse(ctx, db, statement) })
}

// One dedicated connection per read. Never return driver diagnostics, SQL,
// or credentials in an error. Apply both server and client deadlines.
func QueryWarehouse(ctx context.Context, db *sql.DB, statement string) ([]byte, error) {
	return queryReadOnly(ctx, db, statement, 40*time.Second, "SET statement_timeout TO 30000", "SET search_path TO pg_catalog")
}
