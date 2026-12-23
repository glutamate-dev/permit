package git_test

import (
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/git"
	"github.com/glutamate-dev/permit/internal/policy"
)

func TestGitGrant(t *testing.T) {
	g := git.Grant{Name: "site", Created: time.Now(), Workspace: "/work/site", Remote: "origin", URL: "git@example.org:team/site.git", Branches: []string{"main", "agent/*"}, Author: "Dev", Email: "dev@example.org"}
	if !g.Valid() {
		t.Fatal("rejected a valid grant")
	}
	for branch, want := range map[string]bool{"main": true, "agent/a": true, "agent/a/b": true, "agent": false, "agent/": false, "agents/a": false, "Main": false, "main2": false,
		"agent/..": false, "agent/a..b": false, "agent/.a": false, "agent/a.lock": false, "agent/a b": false, "agent/-a": false, "agent/*": false, "HEAD": false, "": false, "agent/a:main": false, "agent/a\nb": false} {
		if g.Allows(branch) != want {
			t.Errorf("%q: want %t", branch, want)
		}
	}
	for url, want := range map[string]bool{"https://example.org/a.git": true, "https://user@example.org/a": true, "ssh://git@example.org:2222/a": true, "git@example.org:a/b.git": true,
		"https://user:secret@example.org/a": false, "http://example.org/a": false, "git://example.org/a": false, "ext::sh -c true": false, "file:///tmp/a": false, "/tmp/a": false, "../a": false,
		"-oProxyCommand=x@example.org:a": false, "git@-oProxyCommand=x:a": false, "ssh://-oProxyCommand=x/a": false, "ssh://-x@example.org/a": false, "https://example.org": false, "https://example.org/a?x=1": false, "": false} {
		if git.ValidGitURL(url) != want {
			t.Errorf("%q: want %t", url, want)
		}
	}
	hash := strings.Repeat("a", 40)
	for _, c := range []struct{ request, code string }{
		{"git scope", ""},
		{"git fetch origin /work/site/.git " + hash, ""},
		{"git push origin /work/site/.git main " + hash, ""},
		{"git push origin /work/site/.git agent/x " + hash + " HEAD bundle-1", ""},
		{"git push origin /work/site/.git other " + hash, "scope"},
		{"git push upstream /work/site/.git main " + hash, "scope"},
		{"git push origin /work/other/.git main " + hash, "scope"},
		{"git fetch origin /work/site/.git --upload-pack=x", "usage"},
		{"git push origin /work/site/.git main HEAD", "usage"},
		{"git push origin /work/site/.git main " + hash + " HEAD ../bundle-1", "usage"},
		{"git push origin /work/site/.git main " + hash + " refs/tags/v1 bundle-1", "usage"},
		{"git push --force", "usage"},
		{"git config --list", "policy"},
		{"git", "policy"},
		{"ecs list-clusters", "policy"},
	} {
		_, err := g.Parse(strings.Fields(c.request))
		if code := policy.Code(err); err == nil && c.code != "" || err != nil && code != c.code {
			t.Errorf("%s: %v", c.request, err)
		}
	}
}
