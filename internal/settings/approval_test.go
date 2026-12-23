package settings

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/kube"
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
	s := aws.Scope{Profile: "test", Region: "us-east-1", Account: "123456789012", Cluster: "demo", Preset: aws.Metadata, Deny: "aws.iam.list-roles"}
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

func TestSavedGrantCannotSilentlyAcquireNewRead(t *testing.T) {
	home := t.TempDir()
	g := kube.Grant{Name: "work", Created: time.Now().UTC(), Namespace: "store", Context: "test", Logs: true, ConfigFiles: []string{"/private/kubeconfig"}, Fingerprint: strings.Repeat("a", 64)}
	if err := SaveKube(home, g); err != nil {
		t.Fatal(err)
	}
	path, err := GrantFile(home, "kubectl", g.Name)
	if err != nil {
		t.Fatal(err)
	}
	previousApproval(t, path, func(a *approval) {
		old := g
		old.Logs = false
		a.Accepted = old.Rules("grant")
	})
	if _, err = LoadKube(home, g.Name); !errors.Is(err, ErrChanged) {
		t.Fatal(err)
	}
	view, err := ReviewGrant(home, "kubectl", g.Name)
	if err != nil {
		t.Fatal(err)
	}
	diff := policy.Diff(view.Accepted, view.Current)
	if len(diff) != 1 || diff[0].ID != "kube.logs" || diff[0].Kind != "added" {
		t.Fatal(diff)
	}
	if err = SaveKube(home, g); err == nil {
		t.Fatal("overwrote a revoked or stale grant")
	}
}

func TestRejectPrototypeOrModifiedApprovals(t *testing.T) {
	s := aws.Scope{Profile: "test", Region: "us-east-1", Account: "123456789012", Cluster: "demo"}
	raw, err := encodeApproval(s, "checkout")
	if err != nil {
		t.Fatal(err)
	}
	old, _ := json.Marshal(s)
	for _, bad := range [][]byte{old, []byte(strings.Replace(string(raw), "test", "changed", 1)), append(raw, '{', '}'), []byte("null")} {
		var target aws.Scope
		if _, err := decodeApproval(bad, &target, "checkout"); err == nil {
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
