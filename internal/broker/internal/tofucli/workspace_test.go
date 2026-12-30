package tofucli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/tofu"
)

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

// private returns a short path, since sockets below it have a length limit.
func private(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/private/tmp", "pt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func checkout(t *testing.T, files map[string]string) Source {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range files {
		write(t, filepath.Join(dir, name), text)
	}
	lock, _ := os.ReadFile(filepath.Join(dir, "infra", LockFile))
	return Source{Checkout: dir, Dir: "infra", Lock: Digest(lock), Backend: tofu.Backend{Type: "local", Config: map[string]any{"path": filepath.Join(dir, "state", "demo.tfstate")}}}
}

func TestCopyHoldsConfigurationOnly(t *testing.T) {
	src := checkout(t, map[string]string{
		"infra/main.tf": "a", "infra/templates/user.tpl": "b", "infra/terraform.tfstate": "secret", "infra/terraform.tfstate.backup": "secret",
		"infra/old.tfplan": "secret", "infra/.terraform/terraform.tfstate": "secret", "infra/.git/config": "x", ".env": "secret",
		"modules/shared/main.tf": "c", "modules/other/main.tf": "d", "infra/.terraform/modules/vpc/main.tf": "e", "common.tf": "f",
		"infra/.terraform/modules/modules.json": `{"Modules":[{"Key":"","Source":"","Dir":"."},{"Key":"s","Source":"../modules/shared","Dir":"../modules/shared"},{"Key":"vpc","Source":"x","Dir":".terraform/modules/vpc"}]}`,
	})
	if err := os.Symlink("../common.tf", filepath.Join(src.Checkout, "infra", "common.tf")); err != nil {
		t.Fatal(err)
	}
	w, err := Open(private(t), Tool{}, src)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	filepath.WalkDir(w.path("work"), func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(w.path("work"), path)
			got = append(got, rel)
		}
		return err
	})
	want := "infra/.terraform/modules/modules.json infra/.terraform/modules/vpc/main.tf infra/common.tf infra/main.tf infra/templates/user.tpl infra/~permit_override.tf.json modules/shared/main.tf"
	if strings.Join(got, " ") != want {
		t.Error(got)
	}
	if info, err := os.Lstat(w.path("work/infra/common.tf")); err != nil || !info.Mode().IsRegular() {
		t.Error("the copy still depends on the checkout", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(w.root); !errors.Is(err, os.ErrNotExist) {
		t.Error("the copy was left behind", err)
	}
}

func TestOpenRefuses(t *testing.T) {
	outside := t.TempDir()
	write(t, filepath.Join(outside, "main.tf"), "x")
	for name, test := range map[string]struct {
		change func(src *Source, dir string)
		want   string
	}{
		"directory outside":      {func(s *Source, dir string) { s.Dir = "../x" }, "inside the checkout"},
		"link to a file outside": {func(s *Source, dir string) { os.Symlink(filepath.Join(outside, "main.tf"), filepath.Join(dir, "b.tf")) }, "Links must stay"},
		"linked directory":       {func(s *Source, dir string) { os.Symlink("../modules", filepath.Join(dir, "m")) }, "Linked directories"},
		"linked target":          {func(s *Source, dir string) { os.Symlink(outside, filepath.Join(s.Checkout, "out")); s.Dir = "out" }, "cannot copy"},
		"module outside": {func(s *Source, dir string) {
			write(t, dir+"/.terraform/modules/modules.json", `{"Modules":[{"Dir":"../../x"}]}`)
		}, "outside the checkout"},
		"broken module list":      {func(s *Source, dir string) { write(t, dir+"/.terraform/modules/modules.json", `{`) }, "Run tofu init"},
		"later override":          {func(s *Source, dir string) { write(t, dir+"/~zz_override.tf", "x") }, "rename"},
		"name that replaces ours": {func(s *Source, dir string) { write(t, dir+"/~permit_override.tofu.json", "x") }, "rename"},
		"name beyond ASCII":       {func(s *Source, dir string) { write(t, dir+"/ä_override.tf", "x") }, "rename"},
		"changed lock file":       {func(s *Source, dir string) { write(t, dir+"/"+LockFile, "provider {}") }, ErrLockChanged.Error()},
		"no configuration":        {func(s *Source, dir string) { os.Remove(dir + "/main.tf") }, "no OpenTofu files"},
		"too large":               {func(s *Source, dir string) { os.Truncate(dir+"/main.tf", maxBytes+1) }, "configuration only"},
		"linked provider file": {func(s *Source, dir string) {
			p := filepath.Join(dir, ".terraform/providers/h/n/t/1", platform)
			os.MkdirAll(p, 0700)
			os.Symlink(filepath.Join(outside, "main.tf"), filepath.Join(p, "terraform-provider-x"))
		}, "other than files"},
	} {
		t.Run(name, func(t *testing.T) {
			src := checkout(t, map[string]string{"infra/main.tf": "", "modules/a.tf": ""})
			test.change(&src, filepath.Join(src.Checkout, "infra"))
			parent := private(t)
			w, err := Open(parent, Tool{}, src)
			if err == nil {
				w.Close()
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Error(err)
			}
			if left, _ := os.ReadDir(parent); len(left) != 0 {
				t.Error("left a copy behind", left)
			}
		})
	}
}
