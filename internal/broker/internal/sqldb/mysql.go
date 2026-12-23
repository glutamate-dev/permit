package sqldb

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	_ "embed"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/database"
)

// Amazon RDS commercial-region root CAs, retrieved from
// https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
//
//go:embed rds-roots.pem
var RDSRoots []byte

type MySQLEndpoint struct {
	Address    string
	Port       uint16
	ResourceID string
}

// Resolve only AWS-owned endpoints. Bind to the immutable resource ID as
// well as the friendly name, so replacing an instance requires a new grant.
func ResolveMySQL(g database.Grant, b awscli.Client) (MySQLEndpoint, error) {
	var target MySQLEndpoint
	if g.MySQL == nil || !g.Valid() || b.Scope != g.AWS {
		return target, database.ErrRDS
	}
	if _, err := b.VerifyIdentity(); err != nil {
		return target, err
	}
	arn := "arn:aws:rds:" + g.AWS.Region + ":" + g.AWS.Account + ":"
	if g.Cluster != "" {
		raw, err := b.Call("rds", "describe-db-clusters", "--db-cluster-identifier", g.Cluster)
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
			return target, database.ErrRDS
		}
		c := reply.DBClusters[0]
		if c.DBClusterIdentifier != g.Cluster || c.DBClusterArn != arn+"cluster:"+g.Cluster ||
			c.Engine != "aurora-mysql" || !c.IAMDatabaseAuthenticationEnabled {
			return target, database.ErrRDS
		}
		target = MySQLEndpoint{c.ReaderEndpoint, c.Port, c.DbClusterResourceId}
	} else {
		id := g.MySQL.Instance
		raw, err := b.Call("rds", "describe-db-instances", "--db-instance-identifier", id)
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
			return target, database.ErrRDS
		}
		i := reply.DBInstances[0]
		if i.DBInstanceIdentifier != id || i.DBInstanceArn != arn+"db:"+id ||
			i.Engine != "mysql" || !i.IAMDatabaseAuthenticationEnabled {
			return target, database.ErrRDS
		}
		target = MySQLEndpoint{i.Endpoint.Address, i.Endpoint.Port, i.DbiResourceId}
	}
	parts := strings.Split(target.Address, ".")
	if !g.ValidResourceID(target.ResourceID) || g.MySQL.ResourceID != "" && target.ResourceID != g.MySQL.ResourceID ||
		target.Port == 0 || len(parts) != 6 || parts[0] != g.TargetName() ||
		parts[2] != g.AWS.Region || strings.Join(parts[3:], ".") != "rds.amazonaws.com" {
		return MySQLEndpoint{}, database.ErrRDS
	}
	label := parts[1]
	if g.Cluster != "" {
		var ok bool
		label, ok = strings.CutPrefix(label, "cluster-ro-")
		if !ok {
			return MySQLEndpoint{}, database.ErrRDS
		}
	}
	if !hostLabel.MatchString(label) {
		return MySQLEndpoint{}, database.ErrRDS
	}
	return target, nil
}

func MySQLConfig(g database.Grant, b awscli.Client) (*mysql.Config, error) {
	if g.MySQL == nil || !g.Pinned() {
		return nil, database.ErrRDS
	}
	target, err := ResolveMySQL(g, b)
	if err != nil {
		return nil, err
	}
	if _, err = b.VerifyIdentity(); err != nil {
		return nil, err
	}
	port := strconv.Itoa(int(target.Port))
	raw, err := b.Call("rds", "generate-db-auth-token", "--hostname", target.Address, "--port", port, "--username", g.DBUser)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(target.Address, port)
	token := strings.TrimSpace(string(raw))
	params, ok := strings.CutPrefix(token, addr+"/?")
	if !ok || len(token) > 65535 || strings.ContainsAny(token, " \r\n\t\x00") {
		return nil, database.ErrToken
	}
	q, err := url.ParseQuery(params)
	if err != nil || q.Get("Action") != "connect" || q.Get("DBUser") != g.DBUser || q.Get("X-Amz-Signature") == "" {
		return nil, database.ErrToken
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(RDSRoots) {
		return nil, database.ErrRDS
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

func QueryMySQL(g database.Grant, ctx context.Context, b awscli.Client, statement string, run func(func() ([]byte, error)) ([]byte, error)) ([]byte, error) {
	cfg, err := MySQLConfig(g, b)
	if err != nil {
		return nil, err
	}
	return run(func() ([]byte, error) { return ReadMySQL(ctx, cfg, statement) })
}

func ReadMySQL(ctx context.Context, cfg *mysql.Config, statement string) ([]byte, error) {
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, ErrDB
	}
	db := sql.OpenDB(connector)
	defer db.Close()
	return queryReadOnly(ctx, db, statement, 20*time.Second, "SET SESSION max_execution_time = 10000")
}
