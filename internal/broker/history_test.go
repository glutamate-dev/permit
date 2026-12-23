package broker

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestJournalOrderingAndFailure(t *testing.T) {
	home := t.TempDir()
	j := testfixture.Journal(t, home)
	calls := 0
	b := AWS{testfixture.Scope, func(args ...string) ([]byte, error) {
		calls++
		data, err := os.ReadFile(j.File.Name())
		if err != nil || !strings.Contains(string(data), `"kind":"decision"`) || strings.Contains(string(data), `"kind":"outcome"`) {
			t.Fatal(string(data), err)
		}
		if args[0] == "ecs" {
			j.File.Close()
		} // Outcome cannot be persisted.
		return testfixture.Read(args...)
	}}
	read := []string{"ecs", "list-clusters"}
	for range 2 {
		if data, err := b.Tracked(read, j); data != nil || !errors.Is(err, audit.ErrHistory) {
			t.Fatal(err, string(data))
		}
	}
	if calls != 2 || !errors.Is(j.Close(false), audit.ErrHistory) {
		t.Fatal("continued after recording failed", calls)
	}
	r := testfixture.Sessions(t, home)
	if len(r.Sessions) != 1 || r.Sessions[0].State != "interrupted" || !strings.Contains(r.Text(), "unconfirmed") || r.Sessions[0].Reads != 0 {
		t.Fatal(r)
	}
	j = testfixture.Journal(t, home)
	j.File.Close()
	if _, err := b.Tracked(read, j); !errors.Is(err, audit.ErrHistory) || calls != 2 {
		t.Fatal(err, calls)
	}
}
