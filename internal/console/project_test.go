package console

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/settings"
)

func TestProjectSetup(t *testing.T) {
	home := configFixture(t, `[profile dev]
region = us-east-1
sso_account_id = 123456789012
`)
	root := t.TempDir()
	path := filepath.Join(root, settings.ProjectFile)
	data := `{"version":1,"preset":"ecs-diagnostics","cluster":"staging","deny":["aws.ecs.list-services"]}`
	if err := os.WriteFile(path, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
	c, err := FirstSetup(home, root, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(render(t, c, 80, 24), ".permit.json") || c.Scope.Profile != "" {
		t.Fatal("missing draft label or active scope")
	}
	press(c, "\x12\r")
	if c.page != review || c.proposed().Preset != aws.Diagnostics || c.proposed().Cluster != "staging" {
		t.Fatal(c.page, c.proposed())
	}
	press(c, "r")
	if !strings.Contains(strings.Join(c.lines, "\n"), "Disabled · aws.ecs.list-services") {
		t.Fatal("missing exclusion")
	}
	press(c, "\x1by")
	if c.work == nil {
		t.Fatal("expected verification")
	}
	c.finish(completion{err: errors.New("identity failed")})
	if _, err := settings.LaunchScope(home, root); !errors.Is(err, settings.ErrNoSettings) {
		t.Fatal(err)
	}
	press(c, "y")
	role := aws.Role{ID: "AROA12345678901234567", Name: "Dev"}
	c.finish(completion{role: role})
	if c.page != confirm || !strings.Contains(render(t, c, 80, 24), "Bind project") {
		t.Fatal(c.page)
	}
	if _, err := settings.LaunchScope(home, root); !errors.Is(err, settings.ErrNoSettings) {
		t.Fatal(err)
	}
	press(c, "y")
	got, err := settings.LaunchScope(home, root)
	if err != nil || !c.quit || got.RoleID != role.ID || got.Profile != "dev" || got.Deny != "aws.ecs.list-services" || got.Cluster != "staging" {
		t.Fatal(got, err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(data, aws.Diagnostics, aws.Metadata, 1)), 0644); err != nil {
		t.Fatal(err)
	}
	p, err := settings.ReadProject(root)
	if err != nil {
		t.Fatal(err)
	}
	s, view, err := settings.ProjectReview(home, root, p)
	if err != nil {
		t.Fatal(err)
	}
	c = NewProject(home, root, s, p, view)
	if c.page != permissions || !strings.Contains(strings.Join(c.lines, "\n"), "+ aws.iam.list-roles") {
		t.Fatal("missing project diff")
	}
	press(c, "y\x1b\x1b")
	if !c.quit || c.work != nil {
		t.Fatal("unexpected verification")
	}
	if _, err := settings.LaunchScope(home, root); !errors.Is(err, settings.ErrProjectChanged) {
		t.Fatal("cancelled review granted access", err)
	}
}

func TestFirstSetupDiscoversOnlyLocalProject(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	path := filepath.Join(root, settings.ProjectFile)
	if err := os.WriteFile(path, []byte("malformed"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := FirstSetup(home, root, false); err == nil {
		t.Fatal("ignored malformed project file")
	}
	child := filepath.Join(root, "sub")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	c, err := FirstSetup(home, child, false)
	if err != nil || c.project != nil {
		t.Fatal("unexpected project inheritance", err)
	}
	if err := os.WriteFile(path, []byte(`{"version":1,"preset":"aws-metadata","cluster":"-"}`), 0644); err != nil {
		t.Fatal(err)
	}
	c, err = FirstSetup(home, root, false)
	if err != nil || c.project == nil || c.proposed().Cluster != "" || c.setupOnly {
		t.Fatal("missing shared project", err)
	}
	press(c, "\x1b")
	if !c.quit || c.Scope.Profile != "" {
		t.Fatal("cancellation accepted a project")
	}
	if _, err := settings.LaunchScope(home, root); !errors.Is(err, settings.ErrNoSettings) {
		t.Fatal(err)
	}
}
