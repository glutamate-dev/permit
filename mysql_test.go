package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const instanceReply = `{"DBInstances":[{"DBInstanceIdentifier":"shop","Engine":"mysql","DBInstanceArn":"arn:aws:rds:eu-central-1:000000000000:db:shop","IAMDatabaseAuthenticationEnabled":true,"DbiResourceId":"db-ABCDEFGHIJKLMN012345678901","Endpoint":{"Address":"shop.abc123.eu-central-1.rds.amazonaws.com","Port":3306}}]}`
const auroraReply = `{"DBClusters":[{"DBClusterIdentifier":"shop","Engine":"aurora-mysql","DBClusterArn":"arn:aws:rds:eu-central-1:000000000000:cluster:shop","IAMDatabaseAuthenticationEnabled":true,"DbClusterResourceId":"cluster-ABCDEFGHIJKLMN012345678901","Endpoint":"shop.cluster-abc123.eu-central-1.rds.amazonaws.com","ReaderEndpoint":"shop.cluster-ro-abc123.eu-central-1.rds.amazonaws.com","Port":3307}]}`

func mysqlFixture(t *testing.T, aurora bool) databaseGrant {
	t.Helper()
	option, prefix := "--instance", "db-"
	if aurora {
		option, prefix = "--cluster", "cluster-"
	}
	g, err := mysqlDB.parseGrant("weekly", exampleGrant(t).AWS, strings.Fields(option+" shop --database app --db-user analyst --table orders=id,status,amount,created_at --table users=id,city"))
	if err != nil {
		t.Fatal(err)
	}
	g.MySQL.ResourceID = prefix + "ABCDEFGHIJKLMN012345678901"
	return g
}

func TestMySQLPolicy(t *testing.T) {
	g := mysqlFixture(t, false)
	for _, tc := range []struct{ input, want string }{
		{"select id from orders where id in (1,2,3) and amount > -2.50 and status like 'P%'", "SELECT `id` FROM `app`.`orders` WHERE `id` IN (1, 2, 3) AND `amount` > -2.50 AND `status` LIKE 'P%' LIMIT 101"},
		{"SELECT id, status FROM orders WHERE id = 42", "SELECT `id`, `status` FROM `app`.`orders` WHERE `id` = 42 LIMIT 101"},
		{"select date(created_at) as day, count(*), SUM(amount) as total from app.orders where status='Paid' and amount>=3.25 group by day order by total desc limit 10", "SELECT date(`created_at`) AS `day`, count(*), sum(`amount`) AS `total` FROM `app`.`orders` WHERE `status` = 'Paid' AND `amount` >= 3.25 GROUP BY 1 ORDER BY 3 DESC LIMIT 10"},
		{"select count(distinct city) from users where city is not null", "SELECT count(DISTINCT `city`) FROM `app`.`users` WHERE `city` IS NOT NULL LIMIT 101"},
	} {
		got, err := g.Views.compileSelect(tc.input, g.Database)
		if got != tc.want || err != nil {
			t.Error(got, err)
		}
	}
	for _, input := range []string{
		"select id from orders where id in ()", "select id from orders where id in (1,id)", "select id from orders where status like city", "select id from orders where id = --1",
		"select * from orders", "select city from orders", "select id from orders where email='private'",
		"select id from users order by amount", "select id from other.orders", "select id from mysql.user",
		"select id from orders into outfile '/tmp/output'", "select id from orders for update",
		"select id from orders;delete from orders", "select id from orders /*!50000 for update */",
		"select id from orders where id=1 #", "select id from orders where id=0x31",
		"select sleep(1) from orders", "select load_file(id) from users", "select @@version from orders",
		"select date_trunc('month',created_at) from orders", "select id from orders where status='a\\' OR 1=1'",
		"select id from orders where id in (select id from users)", "select id from orders limit 101",
	} {
		if got, err := g.Views.compileSelect(input, g.Database); got != "" || !errors.Is(err, errDenied) {
			t.Errorf("accepted %q", input)
		}
	}
	for _, bad := range []string{"", "--instance shop --database app --table orders=id", "--instance shop --cluster shop --database app --db-user user --table orders=id", "--instance shop --database mysql --db-user user --table user=host", "--cluster shop --database app --db-user user --table other.orders=id", "--instance shop --database app --db-user user --table orders=*", "--instance shop --database app --db-user user --table orders=id --password secret"} {
		if _, err := mysqlDB.parseGrant("name", g.AWS, strings.Fields(bad)); err == nil {
			t.Error(bad)
		}
	}
}

func TestMySQLIdentity(t *testing.T) {
	for _, aurora := range []bool{false, true} {
		g := mysqlFixture(t, aurora)
		describe, reply, host, port := "rds describe-db-instances --db-instance-identifier shop", instanceReply, "shop.abc123.eu-central-1.rds.amazonaws.com", "3306"
		if aurora {
			describe, reply, host, port = "rds describe-db-clusters --db-cluster-identifier shop", auroraReply, "shop.cluster-ro-abc123.eu-central-1.rds.amazonaws.com", "3307"
		}
		var calls []string
		token := host + ":" + port + "/?Action=connect&DBUser=analyst&X-Amz-Signature=synthetic"
		b := broker{g.AWS, func(a ...string) ([]byte, error) {
			calls = append(calls, strings.Join(a, " "))
			if a[0] == "sts" {
				return []byte(stsFixture), nil
			}
			if a[1] == "generate-db-auth-token" {
				return []byte(token + "\n"), nil
			}
			return []byte(reply), nil
		}}
		cfg, err := g.mysqlConfig(b)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Net != "tcp" || cfg.Addr != host+":"+port || cfg.User != "analyst" || cfg.DBName != "app" || cfg.Passwd != token ||
			cfg.TLS == nil || cfg.TLS.InsecureSkipVerify || cfg.TLS.ServerName != host || cfg.TLS.MinVersion < tls.VersionTLS12 || cfg.TLS.RootCAs == nil ||
			!cfg.AllowCleartextPasswords || cfg.AllowFallbackToPlaintext || cfg.MultiStatements || cfg.AllowAllFiles {
			t.Fatal("unexpected connection settings")
		}
		if !slices.Equal(calls, []string{"sts get-caller-identity", describe, "sts get-caller-identity", "rds generate-db-auth-token --hostname " + host + " --port " + port + " --username analyst"}) {
			t.Fatal(calls)
		}
		token = "private"
		if _, err = g.mysqlConfig(b); err != errToken {
			t.Fatal(err)
		}
		original := reply
		for _, part := range []string{"true", "mysql", "000000000000", "ABCDEF", "rds.amazonaws.com", "eu-central-1", host} {
			calls = nil
			reply = strings.ReplaceAll(original, part, "wrong")
			if _, err = g.mysqlConfig(b); err != errRDS || len(calls) != 2 {
				t.Fatal(part, err, calls)
			}
		}
	}
}

func TestRDSRoots(t *testing.T) {
	raw := rdsRoots
	count := 0
	for len(bytes.TrimSpace(raw)) != 0 {
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatal("invalid CA bundle")
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !c.IsCA || c.CheckSignatureFrom(c) != nil || !strings.HasPrefix(c.Subject.CommonName, "Amazon RDS ") {
			t.Fatal("unexpected certificate", err)
		}
		raw = rest
		count++
	}
	if count == 0 {
		t.Fatal("empty bundle")
	}
}

func TestMySQLHostAndRevocation(t *testing.T) {
	g := mysqlFixture(t, false)
	home := t.TempDir()
	cwd := saveFixture(t, home, g.AWS)
	cli := filepath.Join(home, "aws")
	script := `#!/bin/sh
case "$*" in
 --version) echo "aws-cli/2.0 fixture";;
 *"sts get-caller-identity") echo '` + stsFixture + `';;
 *"rds describe-db-instances --db-instance-identifier shop") echo '` + instanceReply + `';;
 *) exit 20;;
esac
`
	if err := os.WriteFile(cli, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	old := trustedAWSPaths
	trustedAWSPaths = []string{cli}
	defer func() { trustedAWSPaths = old }()
	t.Setenv("PATH", home)
	if err := saveGrant(home, exampleGrant(t)); err != nil {
		t.Fatal(err)
	}
	run := func(args string) string {
		t.Helper()
		var out bytes.Buffer
		if err := mysqlDB.host(home, cwd, strings.Fields(args), &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	run("save weekly --instance shop --database app --db-user analyst --table orders=id,status,amount,created_at --table users=id,city")
	cwd = t.TempDir()
	if !strings.Contains(run("list"), "shop/app") {
		t.Fatal("missing grant")
	}
	var got databaseGrant
	if json.Unmarshal([]byte(run("show weekly")), &got) != nil {
		t.Fatal("invalid grant")
	}
	g.Created = got.Created
	if !reflect.DeepEqual(g, got) {
		t.Fatal(got)
	}
	calls := 0
	b := broker{g.AWS, func(...string) ([]byte, error) { calls++; return nil, errors.New("offline") }}
	handle := g.handler(context.Background(), home, b)
	data, err := handle([]string{"mysql", "scope"}, nil)
	if err != nil || !bytes.Contains(data, []byte("app.orders")) || bytes.Contains(data, []byte("analyst")) {
		t.Fatal(string(data), err)
	}
	for _, args := range [][]string{{"mysql", "query", "select hidden from orders"}, {"redshift", "scope"}, {"mysql", "query", "select id from orders", "extra"}, {"rds", "describe-db-instances"}} {
		if _, err := handle(args, nil); !errors.Is(err, errDenied) {
			t.Fatal(err)
		}
	}
	q := []string{"mysql", "query", "select id from orders where id=123"}
	if _, err = handle(q, nil); err == nil || calls != 1 {
		t.Fatal(err, calls)
	}
	run("revoke weekly")
	if _, err = handle(q, nil); requestCode(err) != "scope" || calls != 1 {
		t.Fatal(err, calls)
	}
	if _, err = redshift.loadGrant(home, g.Name); err != nil {
		t.Fatal("affected Redshift", err)
	}
	if err = mysqlDB.host(home, cwd, []string{"run", "weekly", "sh"}, io.Discard); err == nil {
		t.Fatal("revoked grant launched")
	}
}
