package testfixture

import (
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/database"
)

func pinnedScope() aws.Scope {
	s := Scope
	s.RoleID = "AROA12345678901234567"
	return s
}

func Redshift(t *testing.T) database.Grant {
	t.Helper()
	s := pinnedScope()
	g, err := database.Redshift.ParseGrant("weekly", s, strings.Fields("--cluster warehouse --database analytics --view reports.orders=country,amount --view reports.users=cohort"))
	if err != nil {
		t.Fatal(err)
	}
	g.Namespace = "arn:aws:redshift:eu-central-1:000000000000:namespace:00000000-1111-2222-3333-444444444444"
	g.Created = time.Now().UTC()
	return g
}

func MySQL(t *testing.T, aurora bool) database.Grant {
	t.Helper()
	option, prefix := "--instance", "db-"
	if aurora {
		option, prefix = "--cluster", "cluster-"
	}
	g, err := database.MySQL.ParseGrant("weekly", pinnedScope(), strings.Fields(option+" shop --database app --db-user analyst --table orders=id,status,amount,created_at --table users=id,city"))
	if err != nil {
		t.Fatal(err)
	}
	g.MySQL.ResourceID = prefix + "ABCDEFGHIJKLMN012345678901"
	g.Created = time.Now().UTC()
	return g
}

const Instance = `{"DBInstances":[{"DBInstanceIdentifier":"shop","Engine":"mysql","DBInstanceArn":"arn:aws:rds:eu-central-1:000000000000:db:shop","IAMDatabaseAuthenticationEnabled":true,"DbiResourceId":"db-ABCDEFGHIJKLMN012345678901","Endpoint":{"Address":"shop.abc123.eu-central-1.rds.amazonaws.com","Port":3306}}]}`

const Aurora = `{"DBClusters":[{"DBClusterIdentifier":"shop","Engine":"aurora-mysql","DBClusterArn":"arn:aws:rds:eu-central-1:000000000000:cluster:shop","IAMDatabaseAuthenticationEnabled":true,"DbClusterResourceId":"cluster-ABCDEFGHIJKLMN012345678901","Endpoint":"shop.cluster-abc123.eu-central-1.rds.amazonaws.com","ReaderEndpoint":"shop.cluster-ro-abc123.eu-central-1.rds.amazonaws.com","Port":3307}]}`

const STS = `{"Account":"000000000000","Arn":"arn:aws:sts::000000000000:assumed-role/Analyst/session","UserId":"AROA12345678901234567:session"}`

const Warehouse = `{"Clusters":[{"ClusterIdentifier":"warehouse","ClusterNamespaceArn":"arn:aws:redshift:eu-central-1:000000000000:namespace:00000000-1111-2222-3333-444444444444","Endpoint":{"Address":"warehouse.abc123.eu-central-1.redshift.amazonaws.com","Port":5439}}]}`
