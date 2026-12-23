package broker

import (
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestChangeScope(t *testing.T) {
	s := testfixture.Scope
	if _, err := s.PinECS("demo"); err == nil {
		t.Fatal("unbound AWS role")
	}
	s.RoleID = "AROA12345678901234567"
	for _, name := range []string{"", "*", "other", "--debug"} {
		if _, err := s.PinECS(name); err == nil {
			t.Error(name)
		}
	}
	s.Cluster = ""
	if _, err := s.PinECS("demo"); err == nil {
		t.Fatal("listing-only scope widened")
	}
	s.Cluster = "*"
	if got, err := s.PinECS("shop"); err != nil || got.Cluster != "shop" || s.Cluster != "*" {
		t.Fatal(got, err)
	}
	for _, line := range []string{"sh", "--ecs * sh", "--ecs a --ecs b sh", "--kubectl x --kubectl y sh", "--kubectl ../a sh", "--ecs a codex --sandbox danger-full-access"} {
		if err := launchChanges(t.TempDir(), t.TempDir(), strings.Fields(line)); err == nil {
			t.Fatal(line)
		}
	}
}
