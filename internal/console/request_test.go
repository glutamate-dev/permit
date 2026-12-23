package console

import (
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestOptionalClusterAndLegacySetup(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	c := New(home, cwd, aws.Scope{}, true)
	press(c, "audit\r123456789012\reu-central-1\r\r")
	if c.page != review || c.proposed().Cluster != "*" || !strings.Contains(render(t, c, 80, 24), "ECS all clusters") {
		t.Fatal(c.draft, c.page)
	}
	for _, value := range []string{"", "*", "demo"} {
		s := testfixture.Scope
		s.Cluster = value
		if _, err := settings.Checkout(home, cwd, &s); err != nil {
			t.Fatal(err)
		}
		stored, err := settings.Checkout(home, cwd, nil)
		c = New(home, cwd, stored, true)
		if err != nil || c.proposed() != s || aws.LocalCluster(aws.ClusterInput(value)) != value {
			t.Fatal(value, c.proposed(), err)
		}
	}
	if aws.LocalCluster("") != "*" || aws.LocalCluster("-") != "" {
		t.Fatal("bad default")
	}
}
