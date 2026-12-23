package policy

import (
	"slices"
	"testing"
)

func testRule(id string) Rule {
	return Rule{Ref: Builtin(id, 1), Action: "test read", Capability: "test.read", Effect: Allow, Fields: []string{"name"}, Example: "read", Blocked: "write"}
}

func TestSnapshotDiffIsDeterministicAndIncludesSameRevisionChanges(t *testing.T) {
	scope := Scope{Source: "checkout"}
	input := []Rule{testRule("test.removed"), testRule("test.edited"), testRule("test.kept")}
	accepted := Effective(scope, input...)
	current := Effective(scope, testRule("test.kept"), testRule("test.added"), testRule("test.edited"))
	current.Rules[1].Fields = append(current.Rules[1].Fields, "other")
	if !accepted.Valid() || !current.Valid() || input[0].ID != "test.removed" || accepted.Digest() == current.Digest() {
		t.Fatal(accepted, current)
	}
	d := Diff(accepted, current)
	if len(d) != 3 || d[0].Kind != "added" || d[0].Before != nil || d[1].Kind != "changed" || d[2].Kind != "removed" || d[2].After != nil {
		t.Fatal(d)
	}
	if !slices.Equal(d[1].Before.Fields, []string{"name"}) || !slices.Equal(d[1].After.Fields, []string{"name", "other"}) {
		t.Fatal(d[1])
	}
	reordered := Effective(scope, input[2], input[0], input[1])
	if reordered.Digest() != accepted.Digest() || len(Diff(accepted, reordered)) != 0 {
		t.Fatal("input order affected identity")
	}
}

func TestMissingAndExcludedRulesCannotAuthorize(t *testing.T) {
	read := testRule("test.read")
	s := Effective(Scope{Source: "session"}, read)
	for _, id := range []string{"test.write", "test.read"} {
		if d := s.Resolve(id, "test write", "", nil); !d.Valid() || d.ErrorValue() == nil {
			t.Fatal(d)
		}
	}
	s.Excluded = []string{read.ID}
	if s.Valid() || s.Resolve(read.ID, read.Action, "read", nil).Effect == Allow {
		t.Fatal("explicit denial lost")
	}
	s.Excluded = nil
	s.Rules[0].Example = "test\nmisleading"
	if s.Valid() {
		t.Fatal("control character in review text")
	}
}

func TestEvidenceRejectsInvalidIdentifiers(t *testing.T) {
	for _, name := range []string{"", "arn:aws:iam:foo", "https://example.test", "abc\nfoo", "../file", "two words", "a\x1b[0m"} {
		if (Resource{Kind: "workload", Name: name}).Valid() {
			t.Errorf("unexpected resource %q", name)
		}
	}
}
