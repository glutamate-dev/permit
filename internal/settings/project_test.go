package settings

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws"
)

const projectExample = `{"version":1,"cluster":"staging","deny":["aws.ecs.list-services"]}`

func writeProject(t *testing.T, dir, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, ProjectFile), []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestProjectInput(t *testing.T) {
	dir := t.TempDir()
	writeProject(t, dir, projectExample)
	p, err := ReadProject(dir)
	if err != nil || p != (Project{"staging", "aws.ecs.list-services"}) {
		t.Fatal(p, err)
	}
	for _, data := range []string{
		"", "null", "[]", "{}", projectExample + "{}", strings.Repeat(" ", maxProject) + projectExample,
		strings.Replace(projectExample, `"version":1`, `"version":2`, 1),
		strings.Replace(projectExample, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(projectExample, `"version":1`, `"version":1,"vers\u0069on":1`, 1),
		strings.Replace(projectExample, `"cluster"`, `"Cluster"`, 1),
		strings.Replace(projectExample, `"version":1`, `"version":1,"Preset":"aws-reads"`, 1),
		strings.Replace(projectExample, `"version":1`, `"version":1,"preset":""`, 1),
		strings.Replace(projectExample, `"cluster":"staging",`, "", 1),
		strings.Replace(projectExample, "staging", "", 1),
		strings.Replace(projectExample, "staging", "../private", 1),
		strings.Replace(projectExample, `["aws.ecs.list-services"]`, "null", 1),
		strings.Replace(projectExample, `["aws.ecs.list-services"]`, "[null]", 1),
		strings.Replace(projectExample, `aws.ecs.list-services`, `aws.ecs.list-services","aws.ecs.list-services`, 1),
		strings.Replace(projectExample, "aws.ecs.list-services", "aws.ecs.list-services,aws.ecs.list-tasks", 1),
		strings.Replace(projectExample, "aws.ecs.list-services", "aws.ecs.unknown", 1),
	} {
		writeProject(t, dir, data)
		if got, err := ReadProject(dir); err == nil || got != (Project{}) {
			t.Fatalf("accepted %.80q", data)
		}
	}
	for _, key := range []string{"account", "profile", "roleID", "command", "region", "credentials", "include", "env", "hooks"} {
		writeProject(t, dir, `{"`+key+`":"SYNTHETIC",`+projectExample[1:])
		if _, err := ReadProject(dir); err == nil || strings.Contains(err.Error(), "SYNTHETIC") {
			t.Fatal(key, err)
		}
	}
}

// A file that asked for a narrow preset must never pass as full read access.
func TestRetiredPresetNeedsAttention(t *testing.T) {
	dir := t.TempDir()
	for preset, want := range map[string]error{"aws-reads": nil, "ecs-diagnostics": errPreset, "aws-metadata": errPreset, "unknown": errPreset} {
		writeProject(t, dir, strings.Replace(projectExample, `"version":1`, `"version":1,"preset":"`+preset+`"`, 1))
		if p, err := ReadProject(dir); !errors.Is(err, want) || want != nil && p != (Project{}) {
			t.Error(preset, p, err)
		}
	}
	if hint(errPreset) != errPreset.Error() {
		t.Error("the session does not learn why access stopped")
	}
}

func TestProjectApprovalCeiling(t *testing.T) {
	home := t.TempDir()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	writeProject(t, sub, `{"version":1,"cluster":"*"}`)
	writeProject(t, root, projectExample)
	if _, err := LaunchScope(home, sub); !errors.Is(err, ErrNoSettings) {
		t.Fatal(err)
	}
	s := aws.Scope{Profile: "test", Account: "123456789012", Region: "us-east-1", RoleID: "AROA12345678901234567", Cluster: "*"}
	if _, err := Checkout(home, root, &s); err != nil {
		t.Fatal(err)
	}
	if got, err := LaunchScope(home, sub); err != nil || got != s {
		t.Fatal("unbound project affected launch", err)
	}
	p, err := ReadProject(root)
	if err != nil {
		t.Fatal(err)
	}
	approved := p.Apply(s)
	if _, err := SaveProject(home, root, approved, false); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveProject(home, root, approved, true); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if len(SavedScopes(home)) != 0 {
		t.Fatal("project ceiling offered as standalone grant")
	}
	for _, data := range []string{
		strings.Replace(projectExample, "staging", "*", 1),
		strings.Replace(projectExample, "staging", "other", 1),
		strings.Replace(projectExample, `["aws.ecs.list-services"]`, "[]", 1),
	} {
		writeProject(t, root, data)
		if got, err := LaunchScope(home, sub); !errors.Is(err, ErrProjectChanged) || got != (aws.Scope{}) {
			t.Fatal(data, got, err)
		}
		if _, err := SaveProject(home, root, approved, false); !errors.Is(err, ErrProjectChanged) {
			t.Fatal("changed during review", err)
		}
	}
	writeProject(t, root, `{"cluster":"-","version":1,"deny":["aws.ecs.list-services","aws.ecs.list-tasks"]}`)
	want := approved
	want.Cluster = ""
	want.Deny += ",aws.ecs.list-tasks"
	if got, err := LaunchScope(home, sub); err != nil || got != want {
		t.Fatal(got, err)
	}
	writeProject(t, root, " "+projectExample+"\n")
	if got, err := LaunchScope(home, sub); err != nil || got != approved {
		t.Fatal(got, err)
	}
	writeProject(t, root, "broken")
	if _, err := LaunchScope(home, sub); err == nil {
		t.Fatal("ignored invalid file")
	}
	if err := os.Remove(filepath.Join(root, ProjectFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := LaunchScope(home, sub); err == nil {
		t.Fatal("ignored missing file")
	}
	writeProject(t, root, projectExample)
	previousApproval(t, checkoutPath(home, root), func(a *approval) { a.Accepted.Rules[0].Revision++ })
	if _, err := LaunchScope(home, sub); !errors.Is(err, ErrChanged) {
		t.Fatal("ignored installed rule drift", err)
	}
}

func TestProjectFileBoundary(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "repo")
	sub := filepath.Join(root, "src")
	if err := os.MkdirAll(sub, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git"), []byte("gitdir: elsewhere"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, ProjectFile)
	paths, err := ProjectPaths(home, sub)
	if err != nil || !slices.Equal(paths, []string{filepath.Join(sub, ProjectFile), path}) {
		t.Fatal(paths, err)
	}
	writeProject(t, home, projectExample)
	for _, link := range []func(string, string) error{os.Symlink, os.Link} {
		if err := link(filepath.Join(home, ProjectFile), path); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadProject(root); err == nil {
			t.Fatal("read aliased config")
		}
		if _, err := ProjectPaths(home, sub); err == nil {
			t.Fatal("accepted aliased config")
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadProject(root); err == nil {
		t.Fatal("accepted directory")
	}
}
