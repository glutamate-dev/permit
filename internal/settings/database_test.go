package settings_test

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestRedshiftStorage(t *testing.T) {
	g := testfixture.Redshift(t)
	home := t.TempDir()
	testfixture.SaveScope(t, home, testfixture.Scope)
	if err := settings.SaveDatabase(home, g); err != nil {
		t.Fatal(err)
	}
	if got, err := settings.LoadDatabase(database.Redshift, home, "weekly"); err != nil || !reflect.DeepEqual(got, g) {
		t.Fatal(got, err)
	}
	if err := settings.SaveDatabase(home, g); err == nil {
		t.Fatal("overwritten")
	}
	if _, err := settings.DatabasePath(database.Redshift, home, "../other"); err == nil {
		t.Fatal("path traversal")
	}
	if !slices.Equal(settings.SavedScopes(home), []aws.Scope{testfixture.Scope}) {
		t.Fatal("grant suggested as metadata")
	}
	file, _ := settings.DatabasePath(database.Redshift, home, "weekly")
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := settings.LoadDatabase(database.Redshift, home, "weekly"); err == nil {
		t.Fatal("public")
	}
	if err := os.Chmod(file, 0600); err != nil {
		t.Fatal(err)
	}
	alias, _ := settings.DatabasePath(database.Redshift, home, "alias")
	if err := os.Symlink(file, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := settings.LoadDatabase(database.Redshift, home, "alias"); err == nil {
		t.Fatal("symlink")
	}
	for _, bad := range []string{"", "--cluster test --database foo", "--view reports.orders=*", "--view pg_catalog.tables=name", "--view reports.orders=x,x", "--view a.b=x --view a.b=y", "--view a.b=foo --db-user ';", "--view a.b=x --cluster foo.com", "--view a.b=x --database bad-name"} {
		if _, err := database.Redshift.ParseGrant("weekly", g.AWS, strings.Fields("--cluster warehouse --database analytics "+bad)); err == nil {
			t.Fatal(bad)
		}
	}
}
