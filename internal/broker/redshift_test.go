package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/cli/proxy"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestRedshiftTransport(t *testing.T) {
	g := testfixture.Redshift(t)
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
	b := AWS{g.AWS, func(...string) ([]byte, error) { calls++; return nil, errors.New("login expired") }}
	j := testfixture.ScopedJournal(t, home, string(g.Kind()), g.Rules("session"))
	if err := settings.SaveDatabase(home, g); err != nil {
		t.Fatal(err)
	}
	var log, out bytes.Buffer
	done := make(chan struct{})
	go func() { defer close(done); databaseHandler(g, ctx, home, b).serve(ctx, dir, &log, j) }()
	defer func() { cancel(); <-done }()
	if err := proxy.Database(database.Redshift, []string{"scope"}, nil, &out); err != nil || !strings.Contains(out.String(), "reports.orders") || strings.Contains(out.String(), g.AWS.Profile) {
		t.Fatal(err, out.String())
	}
	if err := proxy.Client(path, []string{"sts", "get-caller-identity"}, io.Discard); !errors.Is(err, policy.ErrDenied) {
		t.Fatal(err)
	}
	for _, q := range []string{"select private from reports.orders", "select country from reports.orders where country='secret'"} {
		err := proxy.Database(database.Redshift, []string{"query"}, strings.NewReader(q), io.Discard)
		if err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "private") {
			t.Fatal(err)
		}
	}
	cancel()
	<-done
	if calls != 1 {
		t.Fatal(calls)
	}
	if err := j.Close(false); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(j.File.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte("reports.orders")) {
		t.Fatal("missing approved relation")
	}
	for _, s := range []string{"secret", "private", "country", "select count"} {
		if bytes.Contains(raw, []byte(s)) || strings.Contains((&log).String(), s) {
			t.Fatal("activity leak")
		}
	}
	r := testfixture.Sessions(t, home)
	if len(r.Sessions) != 1 || r.Sessions[0].Blocked != 2 || r.Sessions[0].Failed != 1 || r.Sessions[0].Reads != 1 {
		t.Fatal(r)
	}
	if _, err = b.Tracked([]string{"redshift", "query", "select count(*) from reports.orders"}, testfixture.ScopedJournal(t, t.TempDir(), "", b.Scope.Rules("session"))); !errors.Is(err, policy.ErrDenied) {
		t.Fatal(err)
	}
	if _, err = databaseHandler(g, ctx, home, b)([]string{"redshift", "query", "select count(*) from reports.orders"}, j); !errors.Is(err, audit.ErrHistory) || calls != 1 {
		t.Fatal(err, calls)
	}
}

func TestRedshiftRevoke(t *testing.T) {
	home := t.TempDir()
	testfixture.SaveScope(t, home, testfixture.Scope)
	g := testfixture.Redshift(t)
	if err := settings.SaveDatabase(home, g); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := settings.ListDatabase(database.Redshift, home, &out); err != nil || !strings.Contains(out.String(), "weekly") {
		t.Fatal(err, out.String())
	}
	b := AWS{g.AWS, func(...string) ([]byte, error) { t.Fatal("called AWS"); return nil, nil }}
	handle := databaseHandler(g, context.Background(), home, b)
	if err := settings.RevokeDatabase(database.Redshift, home, g.Name); err != nil {
		t.Fatal(err)
	}
	q := []string{"redshift", "query", "select count(*) from reports.orders"}
	if _, err := handle(q, testfixture.ScopedJournal(t, t.TempDir(), string(g.Kind()), g.Rules("session"))); policy.Code(err) != "scope" {
		t.Fatal(err)
	}
	if err := settings.SaveDatabase(home, testfixture.Redshift(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := handle(q, testfixture.ScopedJournal(t, t.TempDir(), string(g.Kind()), g.Rules("session"))); policy.Code(err) != "scope" {
		t.Fatal("recreated grant authorized old session", err)
	}
}

func TestRedshiftHostWithFixtureCLI(t *testing.T) {
	home := t.TempDir()
	g := testfixture.Redshift(t)
	cwd := testfixture.SaveScope(t, home, g.AWS)
	cli := home + "/aws"
	script := `#!/bin/sh
case "$*" in
 --version) echo "aws-cli/2.0 fixture";;
 *"sts get-caller-identity") echo '` + testfixture.STS + `';;
 *"redshift describe-clusters --cluster-identifier warehouse") echo '` + testfixture.Warehouse + `';;
 *) exit 20;;
esac
`
	if err := os.WriteFile(cli, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	old := session.AWSPaths
	session.AWSPaths = []string{cli}
	defer func() { session.AWSPaths = old }()
	t.Setenv("PATH", home)
	var out bytes.Buffer
	run := func(args string) string {
		t.Helper()
		out.Reset()
		if err := DatabaseHost(database.Redshift, home, cwd, strings.Fields(args), &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	run("save sales --cluster warehouse --database analytics --view reports.orders=ordered_at,country,amount")
	cwd = t.TempDir()
	if !strings.Contains(run("list"), "sales") {
		t.Fatal("missing grant")
	}
	var grant database.Grant
	if json.Unmarshal([]byte(run("show sales")), &grant) != nil || !grant.Pinned() {
		t.Fatal("invalid grant")
	}
	if _, err := grant.Views.Compile("SELECT date_trunc('month', ordered_at) AS month, country, sum(amount) AS revenue FROM reports.orders WHERE ordered_at >= '2026-01-01' GROUP BY month, country ORDER BY revenue DESC LIMIT 20"); err != nil {
		t.Fatal(err)
	}
	if _, err := settings.LaunchScope(home, cwd); !errors.Is(err, settings.ErrNoSettings) {
		t.Fatal("implicit AWS metadata access")
	}
	run("revoke sales")
	if run("list") != "" {
		t.Fatal("still listed after revocation")
	}
}
