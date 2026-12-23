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
	"unicode/utf8"

	"github.com/lib/pq"
)

var (
	clusterID   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	hostLabel   = regexp.MustCompile(`^[a-z0-9]{1,63}$`)
	namespaceID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	dbLogin     = regexp.MustCompile(`^[A-Za-z0-9_:.@+=/-]{1,128}$`)
	errTarget   = errors.New("Redshift cluster, account or namespace did not match")
	errDB       = errors.New("Redshift read failed. Check host connectivity, IAM login, database grants, query types and timeout")
	errResult   = errors.New("Redshift result exceeded bounds or contained unsupported data")
)

type redshiftGrant struct {
	Name                                 string
	Created                              time.Time
	AWS                                  scope
	Cluster, Database, DBUser, Namespace string
	Views                                views
}

func (g redshiftGrant) valid() bool {
	return g.AWS.validateLocal() == nil && g.AWS.RoleID != "" && g.AWS.Cluster == "" &&
		clusterID.MatchString(g.Cluster) && !strings.Contains(g.Cluster, "--") && !strings.HasSuffix(g.Cluster, "-") &&
		identifier.MatchString(g.Database) && (g.DBUser == "" || identifier.MatchString(g.DBUser)) && g.Views.valid()
}

type warehouse struct {
	ClusterIdentifier, ClusterNamespaceArn string
	Endpoint                               struct {
		Address string
		Port    uint16
	}
}

// Resolve on the host. A cluster replaced under the same name must be
// reapproved. Only AWS-supplied regional endpoints can receive credentials.
func (g redshiftGrant) resolve(b broker) (warehouse, error) {
	if !g.valid() || b.scope != g.AWS {
		return warehouse{}, errTarget
	}
	if _, err := b.verifyIdentity(); err != nil {
		return warehouse{}, err
	}
	raw, err := b.read("redshift", "describe-clusters", "--cluster-identifier", g.Cluster)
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

func (g redshiftGrant) credentials(b broker, w warehouse) (pq.Config, error) {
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
	raw, err := b.read(args...)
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

func (g redshiftGrant) query(ctx context.Context, b broker, statement string) ([]byte, error) {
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
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, errDB
	}
	defer conn.Close()
	for _, setup := range []string{"SET statement_timeout TO 30000", "SET search_path TO pg_catalog"} {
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
