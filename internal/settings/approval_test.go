package settings

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/policy"
)

func previousApproval(t *testing.T, path string, change func(*approval)) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var a approval
	if err := json.Unmarshal(data, &a); err != nil {
		t.Fatal(err)
	}
	change(&a)
	a.Digest = a.digest()
	data, err = json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCheckoutRuleDriftRequiresNewApproval(t *testing.T) {
	home := t.TempDir()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := aws.Scope{Profile: "test", Region: "us-east-1", Account: "123456789012", Cluster: "demo", Deny: "aws.iam.list-roles"}
	if _, err = Checkout(home, root, &s); err != nil {
		t.Fatal(err)
	}
	path := checkoutPath(home, root)
	previousApproval(t, path, func(a *approval) {
		a.Accepted.Rules[0].Revision++
		a.Accepted.Rules[1].Fields = []string{"previous"}
		a.Accepted.Rules = a.Accepted.Rules[:len(a.Accepted.Rules)-1]
	})
	if got, err := LaunchScope(home, root); !errors.Is(err, ErrChanged) || got != (aws.Scope{}) {
		t.Fatal(got, err)
	}
	if _, err := Checkout(home, root, nil); !errors.Is(err, ErrChanged) {
		t.Fatal(err)
	}
	if len(SavedScopes(home)) != 0 {
		t.Fatal("outdated scope suggested for reuse")
	}
	got, view, err := ReviewCheckout(home, root)
	if err != nil || got != s || !view.Changed() || len(policy.Diff(view.Accepted, view.Current)) != 3 {
		t.Fatal(got, err)
	}
	if _, err := Checkout(home, root, &s); err != nil {
		t.Fatal(err)
	}
	if got, err := LaunchScope(home, root); err != nil || got != s {
		t.Fatal(got, err)
	}
}

// Approvals of a narrower preset stay readable for a review. They must never
// turn into full read access by themselves.
func TestPresetApprovalNeedsReview(t *testing.T) {
	for _, preset := range []string{"", "ecs-diagnostics", "aws-metadata", "aws-reads"} {
		home := t.TempDir()
		root, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		s := aws.Scope{Profile: "test", Region: "us-east-1", Account: "123456789012", Cluster: "demo"}
		if _, err = Checkout(home, root, &s); err != nil {
			t.Fatal(err)
		}
		previousApproval(t, checkoutPath(home, root), func(a *approval) {
			a.Configuration = json.RawMessage(`{"Preset":"` + preset + `",` + string(a.Configuration[1:]))
			a.Accepted.Scope.Preset = "ecs-diagnostics"
			a.Accepted.Rules = []policy.Rule{{Ref: policy.Builtin("aws.ecs.list-clusters", 1), Action: "ecs list-clusters", Effect: policy.Allow, Capability: "aws.metadata",
				Example: "aws ecs list-clusters", Blocked: "aws ecs list-clusters --debug"}}
		})
		if got, err := LaunchScope(home, root); !errors.Is(err, ErrChanged) || got != (aws.Scope{}) || len(SavedScopes(home)) != 0 {
			t.Fatal(preset, got, err)
		}
		if g := LoadAccess(home, root); g.AWS != nil || g.Unavailable["aws"] != ErrChanged.Error() {
			t.Fatal(preset, g)
		}
		got, view, err := ReviewCheckout(home, root)
		if err != nil || got != s || !view.Changed() {
			t.Fatal(preset, got, err)
		}
		if diff := policy.Diff(view.Accepted, view.Current); !slices.ContainsFunc(diff, func(d policy.Difference) bool { return d.ID == aws.ReadsID && d.Kind == "added" }) {
			t.Fatal("the review does not show the wider access", diff)
		}
		if err := SwitchOn(home, root, []string{"aws"}, ""); !errors.Is(err, ErrChanged) {
			t.Fatal("a switch skipped the review", err)
		}
	}
}

// Reviews hold one pending plan and its decision, never anything else.
func TestReviewFilesAcceptOnlyTheirOwnNames(t *testing.T) {
	home := t.TempDir()
	const id = "cs-abcdefghijklmnop"
	if ids, err := ReviewIDs(home, "change"); err != nil || len(ids) != 0 {
		t.Fatal(ids, err)
	}
	if err := publishReview(home, "change", id, struct{}{}); err != nil {
		t.Fatal(err)
	}
	if err := publishReview(home, "change", id, struct{}{}); err == nil {
		t.Fatal("replaced a published review")
	}
	for _, bad := range [][2]string{{"checkout", id}, {"change", "../" + id}, {"change", "work"}, {"", id}} {
		if _, err := ReviewFile(home, bad[0], bad[1]); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	for _, name := range []string{"change-work.json", "change-cs-bcdefghijklmnopq", "decision-cs-cdefghijklmnopqr.json"} {
		if err := os.WriteFile(filepath.Join(Dir(home), name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if ids, err := ReviewIDs(home, "change"); err != nil || len(ids) != 1 || ids[0] != id {
		t.Fatal(ids, err)
	}
}

func TestRejectPrototypeOrModifiedApprovals(t *testing.T) {
	s := aws.Scope{Profile: "test", Region: "us-east-1", Account: "123456789012", Cluster: "demo"}
	raw, err := encodeApproval(s, false)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := json.Marshal(s)
	for _, bad := range [][]byte{old, []byte(strings.Replace(string(raw), "test", "changed", 1)), append(raw, '{', '}'), []byte("null")} {
		if _, _, err := decodeApproval(bad); err == nil {
			t.Fatal("invalid envelope accepted")
		}
	}
	home := t.TempDir()
	if err = os.MkdirAll(Root(home), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(t.TempDir(), Dir(home)); err != nil {
		t.Fatal(err)
	}
	if _, err = Checkout(home, t.TempDir(), &s); err == nil {
		t.Fatal("settings written through symlink")
	}
}

func TestApprovalRejectsUnknownConfiguration(t *testing.T) {
	home := t.TempDir()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := aws.Scope{Profile: "test", Region: "us-east-1", Account: "123456789012"}
	if _, err := Checkout(home, root, &s); err != nil {
		t.Fatal(err)
	}
	previousApproval(t, checkoutPath(home, root), func(a *approval) {
		a.Configuration = json.RawMessage(`{"futureScopeLimit":"not understood",` + string(a.Configuration[1:]))
	})
	if _, err := LaunchScope(home, root); err == nil {
		t.Fatal("ignored an unknown configuration field")
	}
}
