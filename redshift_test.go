package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/lib/pq"
)

func exampleGrant(t *testing.T) databaseGrant {
	t.Helper()
	s := testScope
	s.RoleID = "AROA12345678901234567"
	g, err := redshift.parseGrant("weekly", s, strings.Fields("--cluster warehouse --database analytics --view reports.orders=country,amount --view reports.users=cohort"))
	if err != nil {
		t.Fatal(err)
	}
	g.Namespace = "arn:aws:redshift:eu-central-1:000000000000:namespace:00000000-1111-2222-3333-444444444444"
	return g
}

func TestRedshiftStorage(t *testing.T) {
	g := exampleGrant(t)
	home := t.TempDir()
	saveFixture(t, home, testScope)
	if err := saveGrant(home, g); err != nil {
		t.Fatal(err)
	}
	if got, err := redshift.loadGrant(home, "weekly"); err != nil || !reflect.DeepEqual(got, g) {
		t.Fatal(got, err)
	}
	if err := saveGrant(home, g); err == nil {
		t.Fatal("overwritten")
	}
	if _, err := redshift.grantPath(home, "../other"); err == nil {
		t.Fatal("path traversal")
	}
	if !slices.Equal(savedScopes(home), []scope{testScope}) {
		t.Fatal("grant suggested as metadata")
	}
	file, _ := redshift.grantPath(home, "weekly")
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := redshift.loadGrant(home, "weekly"); err == nil {
		t.Fatal("public")
	}
	if err := os.Chmod(file, 0600); err != nil {
		t.Fatal(err)
	}
	alias, _ := redshift.grantPath(home, "alias")
	if err := os.Symlink(file, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := redshift.loadGrant(home, "alias"); err == nil {
		t.Fatal("symlink")
	}
	for _, bad := range []string{"", "--cluster test --database foo", "--view reports.orders=*", "--view pg_catalog.tables=name", "--view reports.orders=x,x", "--view a.b=x --view a.b=y", "--view a.b=foo --db-user ';", "--view a.b=x --cluster foo.com", "--view a.b=x --database bad-name"} {
		if _, err := redshift.parseGrant("weekly", g.AWS, strings.Fields("--cluster warehouse --database analytics "+bad)); err == nil {
			t.Fatal(bad)
		}
	}
}

const stsFixture = `{"Account":"000000000000","Arn":"arn:aws:sts::000000000000:assumed-role/Analyst/session","UserId":"AROA12345678901234567:session"}`
const clusterFixture = `{"Clusters":[{"ClusterIdentifier":"warehouse","ClusterNamespaceArn":"arn:aws:redshift:eu-central-1:000000000000:namespace:00000000-1111-2222-3333-444444444444","Endpoint":{"Address":"warehouse.abc123.eu-central-1.redshift.amazonaws.com","Port":5439}}]}`

func TestRedshiftCredentials(t *testing.T) {
	g := exampleGrant(t)
	for _, user := range []string{"", "analyst"} {
		g.DBUser = user
		var calls []string
		b := broker{g.AWS, func(a ...string) ([]byte, error) {
			calls = append(calls, strings.Join(a, " "))
			if a[0] == "sts" {
				return []byte(stsFixture), nil
			}
			if a[1] == "describe-clusters" {
				return []byte(clusterFixture), nil
			}
			return []byte(`{"DbUser":"IAM:analyst","DbPassword":"fixture-secret"}`), nil
		}}
		w, err := g.resolve(b)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := g.credentials(b, w)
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
		b := broker{g.AWS, func(a ...string) ([]byte, error) {
			v := clusterFixture
			if a[0] == "sts" {
				v = stsFixture
			} else if bad == "{}" {
				v = "{}"
			}
			return []byte(strings.ReplaceAll(v, bad, "invalid")), nil
		}}
		if _, err := g.resolve(b); err == nil {
			t.Fatal(bad)
		}
	}
}

func TestRedshiftTransport(t *testing.T) {
	g := exampleGrant(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	home, path := t.TempDir(), t.TempDir()
	t.Setenv("PERMIT_SESSION", path)
	dir, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	calls := 0
	b := broker{g.AWS, func(...string) ([]byte, error) { calls++; return nil, errors.New("login expired") }}
	j := testJournal(t, home, false)
	if err := saveGrant(home, g); err != nil {
		t.Fatal(err)
	}
	var log, out bytes.Buffer
	done := make(chan struct{})
	go func() { defer close(done); g.handler(ctx, home, b).serve(ctx, dir, &log, j) }()
	defer func() { cancel(); <-done }()
	if err := redshift.command([]string{"scope"}, nil, &out); err != nil || !strings.Contains(out.String(), "reports.orders") || strings.Contains(out.String(), g.AWS.Profile) {
		t.Fatal(err, out.String())
	}
	if err := client(path, []string{"sts", "get-caller-identity"}, io.Discard); !errors.Is(err, errDenied) {
		t.Fatal(err)
	}
	for _, q := range []string{"select private from reports.orders", "select country from reports.orders where country='secret'"} {
		err := redshift.command([]string{"query"}, strings.NewReader(q), io.Discard)
		if err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "private") {
			t.Fatal(err)
		}
	}
	cancel()
	<-done
	if calls != 1 {
		t.Fatal(calls)
	}
	if err := j.close(false); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(j.file.Name())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"secret", "private", "orders", "country"} {
		if bytes.Contains(raw, []byte(s)) || strings.Contains(log.String(), s) {
			t.Fatal("activity leak")
		}
	}
	r := readSessions(t, home, false)
	if len(r.Sessions) != 1 || r.Sessions[0].Blocked != 2 || r.Sessions[0].Failed != 1 || r.Sessions[0].Reads != 1 {
		t.Fatal(r)
	}
	if _, err = b.tracked([]string{"redshift", "query", "select count(*) from reports.orders"}, nil); !errors.Is(err, errDenied) {
		t.Fatal(err)
	}
	if _, err = g.handler(ctx, home, b)([]string{"redshift", "query", "select count(*) from reports.orders"}, j); !errors.Is(err, errHistory) || calls != 1 {
		t.Fatal(err, calls)
	}
}

func TestRedshiftLaunch(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PGPASSWORD", "secret")
	t.Setenv("DATABASE_URL", "secret")
	t.Setenv("REDSHIFT_PASS", "secret")
	t.Setenv("PATH", home)
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	for _, agent := range []string{"codex", "sh"} {
		cmd, err := buildSession(agent, nil, "/private/tmp/permit-test", home, t.TempDir(), sessionOptions{database: redshift})
		if err != nil {
			t.Fatal(err)
		}
		args, _ := json.Marshal(cmd.Args)
		if !bytes.Contains(args, []byte(".pgpass")) || agent == "codex" && !bytes.Contains(args, []byte("permit redshift scope")) || !slices.Contains(cmd.Env, "PERMIT_MODE=redshift") {
			t.Fatal(cmd.Args)
		}
		for _, v := range cmd.Env {
			if strings.HasSuffix(v, "=secret") {
				t.Fatal("secret passed to launcher")
			}
		}
	}
}

func TestRedshiftRevoke(t *testing.T) {
	home := t.TempDir()
	saveFixture(t, home, testScope)
	g := exampleGrant(t)
	if err := saveGrant(home, g); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := redshift.listGrants(home, &out); err != nil || !strings.Contains(out.String(), "weekly") {
		t.Fatal(err, out.String())
	}
	b := broker{g.AWS, func(...string) ([]byte, error) { t.Fatal("called AWS"); return nil, nil }}
	handle := g.handler(context.Background(), home, b)
	if err := redshift.revokeGrant(home, g.Name); err != nil {
		t.Fatal(err)
	}
	q := []string{"redshift", "query", "select count(*) from reports.orders"}
	if _, err := handle(q, nil); requestCode(err) != "scope" {
		t.Fatal(err)
	}
	if err := saveGrant(home, exampleGrant(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := handle(q, nil); requestCode(err) != "scope" {
		t.Fatal("recreated grant authorized old session", err)
	}
}

func TestRedshiftHostWithFixtureCLI(t *testing.T) {
	home := t.TempDir()
	g := exampleGrant(t)
	cwd := saveFixture(t, home, g.AWS)
	cli := home + "/aws"
	script := `#!/bin/sh
case "$*" in
 --version) echo "aws-cli/2.0 fixture";;
 *"sts get-caller-identity") echo '` + stsFixture + `';;
 *"redshift describe-clusters --cluster-identifier warehouse") echo '` + clusterFixture + `';;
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
	var out bytes.Buffer
	run := func(args string) string {
		t.Helper()
		out.Reset()
		if err := redshift.host(home, cwd, strings.Fields(args), &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	run("save sales --cluster warehouse --database analytics --view reports.orders=ordered_at,country,amount")
	cwd = t.TempDir()
	if !strings.Contains(run("list"), "sales") {
		t.Fatal("missing grant")
	}
	var grant databaseGrant
	if json.Unmarshal([]byte(run("show sales")), &grant) != nil || !grant.pinned() {
		t.Fatal("invalid grant")
	}
	if _, err := grant.Views.compile("SELECT date_trunc('month', ordered_at) AS month, country, sum(amount) AS revenue FROM reports.orders WHERE ordered_at >= '2026-01-01' GROUP BY month, country ORDER BY revenue DESC LIMIT 20"); err != nil {
		t.Fatal(err)
	}
	if _, err := launchScope(home, cwd); !errors.Is(err, errNoSettings) {
		t.Fatal("implicit AWS metadata access")
	}
	run("revoke sales")
	if run("list") != "" {
		t.Fatal("still listed after revocation")
	}
}
