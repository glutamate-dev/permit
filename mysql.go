package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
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

// Amazon RDS commercial-region root CAs, retrieved from
// https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
//
//go:embed rds-roots.pem
var rdsRoots []byte

type mysqlTarget struct {
	Instance   string `json:",omitempty"`
	ResourceID string
}

type mysqlEndpoint struct {
	Address    string
	Port       uint16
	ResourceID string
}

var (
	mysqlUser = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,31}$`)
	rdsID     = regexp.MustCompile(`^[A-Z0-9]{1,64}$`)
	errRDS    = errors.New("Expected the approved RDS MySQL instance or Aurora MySQL cluster with IAM authentication enabled")
	errToken  = errors.New("Unable to obtain a temporary MySQL login for the approved endpoint")
)

func (g databaseGrant) validMySQL() bool {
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

func (g databaseGrant) validResourceID(id string) bool {
	prefix := "db-"
	if g.Cluster != "" {
		prefix = "cluster-"
	}
	s, ok := strings.CutPrefix(id, prefix)
	return ok && rdsID.MatchString(s)
}

// Resolve only AWS-owned endpoints. Bind to the immutable resource ID as
// well as the friendly name, so replacing an instance requires a new grant.
func (g databaseGrant) resolveMySQL(b broker) (mysqlEndpoint, error) {
	var target mysqlEndpoint
	if g.MySQL == nil || !g.valid() || b.scope != g.AWS {
		return target, errRDS
	}
	if _, err := b.verifyIdentity(); err != nil {
		return target, err
	}
	arn := "arn:aws:rds:" + g.AWS.Region + ":" + g.AWS.Account + ":"
	if g.Cluster != "" {
		raw, err := b.read("rds", "describe-db-clusters", "--db-cluster-identifier", g.Cluster)
		if err != nil {
			return target, err
		}
		var reply struct {
			DBClusters []struct {
				DBClusterIdentifier, DBClusterArn, DbClusterResourceId, Engine, ReaderEndpoint string
				Port                                                                           uint16
				IAMDatabaseAuthenticationEnabled                                               bool
			}
		}
		if json.Unmarshal(raw, &reply) != nil || len(reply.DBClusters) != 1 {
			return target, errRDS
		}
		c := reply.DBClusters[0]
		if c.DBClusterIdentifier != g.Cluster || c.DBClusterArn != arn+"cluster:"+g.Cluster ||
			c.Engine != "aurora-mysql" || !c.IAMDatabaseAuthenticationEnabled {
			return target, errRDS
		}
		target = mysqlEndpoint{c.ReaderEndpoint, c.Port, c.DbClusterResourceId}
	} else {
		id := g.MySQL.Instance
		raw, err := b.read("rds", "describe-db-instances", "--db-instance-identifier", id)
		if err != nil {
			return target, err
		}
		var reply struct {
			DBInstances []struct {
				DBInstanceIdentifier, DBInstanceArn, DbiResourceId, Engine string
				IAMDatabaseAuthenticationEnabled                           bool
				Endpoint                                                   struct {
					Address string
					Port    uint16
				}
			}
		}
		if json.Unmarshal(raw, &reply) != nil || len(reply.DBInstances) != 1 {
			return target, errRDS
		}
		i := reply.DBInstances[0]
		if i.DBInstanceIdentifier != id || i.DBInstanceArn != arn+"db:"+id ||
			i.Engine != "mysql" || !i.IAMDatabaseAuthenticationEnabled {
			return target, errRDS
		}
		target = mysqlEndpoint{i.Endpoint.Address, i.Endpoint.Port, i.DbiResourceId}
	}
	parts := strings.Split(target.Address, ".")
	if !g.validResourceID(target.ResourceID) || g.MySQL.ResourceID != "" && target.ResourceID != g.MySQL.ResourceID ||
		target.Port == 0 || len(parts) != 6 || parts[0] != g.targetName() ||
		parts[2] != g.AWS.Region || strings.Join(parts[3:], ".") != "rds.amazonaws.com" {
		return mysqlEndpoint{}, errRDS
	}
	label := parts[1]
	if g.Cluster != "" {
		var ok bool
		label, ok = strings.CutPrefix(label, "cluster-ro-")
		if !ok {
			return mysqlEndpoint{}, errRDS
		}
	}
	if !hostLabel.MatchString(label) {
		return mysqlEndpoint{}, errRDS
	}
	return target, nil
}

func (g databaseGrant) mysqlConfig(b broker) (*mysql.Config, error) {
	if g.MySQL == nil || !g.pinned() {
		return nil, errRDS
	}
	target, err := g.resolveMySQL(b)
	if err != nil {
		return nil, err
	}
	if _, err = b.verifyIdentity(); err != nil {
		return nil, err
	}
	port := strconv.Itoa(int(target.Port))
	raw, err := b.read("rds", "generate-db-auth-token", "--hostname", target.Address, "--port", port, "--username", g.DBUser)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(target.Address, port)
	token := strings.TrimSpace(string(raw))
	params, ok := strings.CutPrefix(token, addr+"/?")
	if !ok || len(token) > 65535 || strings.ContainsAny(token, " \r\n\t\x00") {
		return nil, errToken
	}
	q, err := url.ParseQuery(params)
	if err != nil || q.Get("Action") != "connect" || q.Get("DBUser") != g.DBUser || q.Get("X-Amz-Signature") == "" {
		return nil, errToken
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rdsRoots) {
		return nil, errRDS
	}
	cfg := mysql.NewConfig()
	cfg.Net, cfg.Addr, cfg.DBName = "tcp", addr, g.Database
	cfg.User, cfg.Passwd = g.DBUser, token
	// IAM uses mysql_clear_password inside the verified TLS channel.
	cfg.TLS = &tls.Config{ServerName: target.Address, RootCAs: roots, MinVersion: tls.VersionTLS12}
	cfg.AllowCleartextPasswords = true
	cfg.AllowFallbackToPlaintext = false
	cfg.Timeout, cfg.ReadTimeout, cfg.WriteTimeout = 8*time.Second, 15*time.Second, 8*time.Second
	cfg.Logger = log.New(io.Discard, "", 0)
	return cfg, nil
}

func (g databaseGrant) queryMySQL(ctx context.Context, b broker, statement string) ([]byte, error) {
	cfg, err := g.mysqlConfig(b)
	if err != nil {
		return nil, err
	}
	return readMySQL(ctx, cfg, statement)
}

func readMySQL(ctx context.Context, cfg *mysql.Config, statement string) ([]byte, error) {
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, errDB
	}
	db := sql.OpenDB(connector)
	defer db.Close()
	return queryReadOnly(ctx, db, statement, 20*time.Second, "SET SESSION max_execution_time = 10000")
}
