package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestMySQLHostAndRevocation(t *testing.T) {
	g := testfixture.MySQL(t, false)
	home := t.TempDir()
	cwd := testfixture.SaveScope(t, home, g.AWS)
	cli := filepath.Join(home, "aws")
	script := `#!/bin/sh
case "$*" in
 --version) echo "aws-cli/2.0 fixture";;
 *"sts get-caller-identity") echo '` + testfixture.STS + `';;
 *"rds describe-db-instances --db-instance-identifier shop") echo '` + testfixture.Instance + `';;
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
	if err := settings.SaveDatabase(home, testfixture.Redshift(t)); err != nil {
		t.Fatal(err)
	}
	run := func(args string) string {
		t.Helper()
		var out bytes.Buffer
		if err := DatabaseHost(database.MySQL, home, cwd, strings.Fields(args), &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	run("save weekly --instance shop --database app --db-user analyst --table orders=id,status,amount,created_at --table users=id,city")
	cwd = t.TempDir()
	if !strings.Contains(run("list"), "shop/app") {
		t.Fatal("missing grant")
	}
	var got database.Grant
	if json.Unmarshal([]byte(run("show weekly")), &got) != nil {
		t.Fatal("invalid grant")
	}
	g.Created = got.Created
	if !reflect.DeepEqual(g, got) {
		t.Fatal(got)
	}
	calls := 0
	b := AWS{g.AWS, func(...string) ([]byte, error) { calls++; return nil, errors.New("offline") }}
	handle := databaseHandler(g, context.Background(), home, b)
	data, err := handle([]string{"mysql", "scope"}, testfixture.ScopedJournal(t, t.TempDir(), string(g.Kind()), g.Rules("session")))
	if err != nil || !bytes.Contains(data, []byte("app.orders")) || bytes.Contains(data, []byte("analyst")) {
		t.Fatal(string(data), err)
	}
	for _, args := range [][]string{{"mysql", "query", "select hidden from orders"}, {"redshift", "scope"}, {"mysql", "query", "select id from orders", "extra"}, {"rds", "describe-db-instances"}} {
		if _, err := handle(args, testfixture.ScopedJournal(t, t.TempDir(), string(g.Kind()), g.Rules("session"))); !errors.Is(err, policy.ErrDenied) {
			t.Fatal(err)
		}
	}
	q := []string{"mysql", "query", "select id from orders where id=123"}
	if _, err = handle(q, testfixture.ScopedJournal(t, t.TempDir(), string(g.Kind()), g.Rules("session"))); err == nil || calls != 1 {
		t.Fatal(err, calls)
	}
	run("revoke weekly")
	if _, err = handle(q, testfixture.ScopedJournal(t, t.TempDir(), string(g.Kind()), g.Rules("session"))); policy.Code(err) != "scope" || calls != 1 {
		t.Fatal(err, calls)
	}
	if _, err = settings.LoadDatabase(database.Redshift, home, g.Name); err != nil {
		t.Fatal("affected Redshift", err)
	}
	if err = DatabaseHost(database.MySQL, home, cwd, []string{"run", "weekly", "sh"}, io.Discard); err == nil {
		t.Fatal("revoked grant launched")
	}
}
