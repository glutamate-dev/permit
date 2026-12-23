package sqldb_test

import (
	"crypto/tls"
	"slices"
	"strings"
	"testing"

	"github.com/lib/pq"

	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/broker/internal/sqldb"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestMySQLIdentity(t *testing.T) {
	for _, aurora := range []bool{false, true} {
		g := testfixture.MySQL(t, aurora)
		describe, reply, host, port := "rds describe-db-instances --db-instance-identifier shop", testfixture.Instance, "shop.abc123.eu-central-1.rds.amazonaws.com", "3306"
		if aurora {
			describe, reply, host, port = "rds describe-db-clusters --db-cluster-identifier shop", testfixture.Aurora, "shop.cluster-ro-abc123.eu-central-1.rds.amazonaws.com", "3307"
		}
		var calls []string
		token := host + ":" + port + "/?Action=connect&DBUser=analyst&X-Amz-Signature=synthetic"
		b := awscli.Client{Scope: g.AWS, Call: func(a ...string) ([]byte, error) {
			calls = append(calls, strings.Join(a, " "))
			if a[0] == "sts" {
				return []byte(testfixture.STS), nil
			}
			if a[1] == "generate-db-auth-token" {
				return []byte(token + "\n"), nil
			}
			return []byte(reply), nil
		}}
		cfg, err := sqldb.MySQLConfig(g, b)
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
		if _, err = sqldb.MySQLConfig(g, b); err != database.ErrToken {
			t.Fatal(err)
		}
		original := reply
		for _, part := range []string{"true", "mysql", "000000000000", "ABCDEF", "rds.amazonaws.com", "eu-central-1", host} {
			calls = nil
			reply = strings.ReplaceAll(original, part, "wrong")
			if _, err = sqldb.MySQLConfig(g, b); err != database.ErrRDS || len(calls) != 2 {
				t.Fatal(part, err, calls)
			}
		}
	}
}

func TestRedshiftCredentials(t *testing.T) {
	g := testfixture.Redshift(t)
	for _, user := range []string{"", "analyst"} {
		g.DBUser = user
		var calls []string
		b := awscli.Client{Scope: g.AWS, Call: func(a ...string) ([]byte, error) {
			calls = append(calls, strings.Join(a, " "))
			if a[0] == "sts" {
				return []byte(testfixture.STS), nil
			}
			if a[1] == "describe-clusters" {
				return []byte(testfixture.Warehouse), nil
			}
			return []byte(`{"DbUser":"IAM:analyst","DbPassword":"fixture-secret"}`), nil
		}}
		w, err := sqldb.Resolve(g, b)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := sqldb.Credentials(g, b, w)
		if err != nil || cfg.Host != "warehouse.abc123.eu-central-1.redshift.amazonaws.com" || cfg.Port != 5439 || cfg.SSLMode != pq.SSLModeVerifyFull || cfg.Database != "analytics" || cfg.User != "IAM:analyst" || cfg.Password != "fixture-secret" {
			t.Fatal(err)
		}
		want := "redshift get-cluster-credentials-with-iam --cluster-identifier warehouse --db-name analytics --duration-seconds 900"
		if user != "" {
			want = "redshift get-cluster-credentials --cluster-identifier warehouse --db-name analytics --duration-seconds 900 --db-user analyst --no-auto-create"
		}
		if !slices.Equal(calls, []string{"sts get-caller-identity", "redshift describe-clusters --cluster-identifier warehouse", "sts get-caller-identity", want}) {
			t.Fatal(calls)
		}
	}
	for _, bad := range []string{"{}", "warehouse.abc123", "eu-central-1", "redshift.amazonaws.com", "444444444444", "5439", "AROA"} {
		b := awscli.Client{Scope: g.AWS, Call: func(a ...string) ([]byte, error) {
			v := testfixture.Warehouse
			if a[0] == "sts" {
				v = testfixture.STS
			} else if bad == "{}" {
				v = "{}"
			}
			return []byte(strings.ReplaceAll(v, bad, "invalid")), nil
		}}
		if _, err := sqldb.Resolve(g, b); err == nil {
			t.Fatal(bad)
		}
	}
}
