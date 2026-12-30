package install

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/store"
)

type calls struct {
	launch []string
	fail   bool
}

func fresh(t *testing.T) (System, *calls) {
	t.Helper()
	home := t.TempDir()
	c := &calls{}
	return System{Home: home, Program: "/opt/homebrew/bin/permit", Shell: "/bin/zsh", Codex: filepath.Join(t.TempDir(), "codex", "requirements.toml"), Exchange: filepath.Join(t.TempDir(), "x"), HasCodex: true,
		Launch: func(args ...string) error {
			c.launch = append(c.launch, args[0])
			return nil
		},
		Root: func(args ...string) error {
			if c.fail {
				return errors.New("wrong password")
			}
			return exec.Command(args[0], args[1:]...).Run()
		}}, c
}

// files returns every file and link below dir with its mode and content.
func files(t *testing.T, dir string) map[string]string {
	t.Helper()
	all := map[string]string{}
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(dir, path)
		info, _ := d.Info()
		content := info.Mode().String()
		if d.Type().IsRegular() {
			data, _ := os.ReadFile(path)
			content += string(data)
		} else if d.Type()&fs.ModeSymlink != 0 {
			target, _ := os.Readlink(path)
			content += target
		}
		all[rel] = content
		return nil
	})
	return all
}

func TestOnAndOffLeaveNoTrace(t *testing.T) {
	for name, content := range map[string]map[string]string{
		"nothing":           {},
		"ordinary":          {".zshrc": "export A=1\n", ".zprofile": "eval x\n"},
		"no last line":      {".zshrc": "export A=1"},
		"empty":             {".zshrc": "", ".zprofile": "\n"},
		"with blank lines":  {".zshrc": "\n\nA\n\n"},
		"dotfiles by links": {"dotfiles/zshrc": "export A=1\n"},
	} {
		t.Run(name, func(t *testing.T) {
			s, c := fresh(t)
			os.MkdirAll(filepath.Join(s.Home, "Library/LaunchAgents"), 0700)
			for file, text := range content {
				path := filepath.Join(s.Home, file)
				os.MkdirAll(filepath.Dir(path), 0700)
				os.WriteFile(path, []byte(text), 0640)
				if strings.HasPrefix(file, "dotfiles") {
					os.Symlink("dotfiles/zshrc", filepath.Join(s.Home, ".zshrc"))
				}
			}
			before := files(t, s.Home)
			for range 2 { // a second time changes nothing more
				if err := s.On(); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{".zshrc", ".zprofile"} {
				data, _ := os.ReadFile(filepath.Join(s.Home, name))
				if strings.Count(string(data), s.line()) != 1 || !strings.HasSuffix(string(data), s.line()+"\n") {
					t.Errorf("%s: %q", name, data)
				}
			}
			for _, name := range []string{"aws", "claude", "codex"} {
				if target, _ := os.Readlink(filepath.Join(store.Bin(s.Home), name)); target != s.Program {
					t.Error(name, target)
				}
			}
			if !s.CodexHidden() || c.launch[len(c.launch)-1] != "bootstrap" {
				t.Error(c.launch)
			}
			if err := s.Off(); err != nil {
				t.Fatal(err)
			}
			os.RemoveAll(store.Root(s.Home)) // settings and history stay on purpose
			after := files(t, s.Home)
			for path, want := range before {
				if after[path] != want {
					t.Errorf("%s was %q, is %q", path, want, after[path])
				}
			}
			if len(after) != len(before) {
				t.Error("left something", after)
			}
			if _, err := os.Stat(filepath.Dir(s.Codex)); err == nil {
				t.Error("left the Codex directory")
			}
		})
	}
}

func TestLaterEditsStay(t *testing.T) {
	s, _ := fresh(t)
	path := filepath.Join(s.Home, ".zshrc")
	os.WriteFile(path, []byte("a"), 0600)
	if err := addLine(path, s.line()); err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("b\n")
	f.Close()
	if err := removeLine(path, s.line()); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(path); string(data) != "a\nb\n" {
		t.Errorf("%q", data)
	}
}

func TestOthersCodexFileStays(t *testing.T) {
	s, _ := fresh(t)
	os.MkdirAll(filepath.Dir(s.Codex), 0755)
	const own = "allowed_approval_policies = [\"on-request\"]\n"
	os.WriteFile(s.Codex, []byte(own), 0644)
	if err := s.On(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(store.Bin(s.Home), "codex")); err == nil || s.CodexHidden() {
		t.Error("claims to protect Codex")
	}
	if err := s.Off(); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(s.Codex); string(data) != own {
		t.Errorf("%q", data)
	}
}

func TestFailedPasswordChangesNoShell(t *testing.T) {
	s, c := fresh(t)
	c.fail = true
	if err := s.On(); err == nil {
		t.Fatal("no error")
	}
	if _, err := os.Stat(filepath.Join(s.Home, ".zshrc")); err == nil || len(c.launch) > 0 {
		t.Error("went on")
	}
}

func TestCheck(t *testing.T) {
	s, _ := fresh(t)
	if _, on := s.Check(); on {
		t.Error("on before the start")
	}
	if err := s.On(); err != nil {
		t.Fatal(err)
	}
	real := t.TempDir()
	os.WriteFile(filepath.Join(real, "claude"), nil, 0700)
	os.WriteFile(filepath.Join(real, "aws"), nil, 0700)
	s.Program = filepath.Join(real, "claude") // the links need a target here
	s.link()
	state := func(name string) Part {
		parts, on := s.Check()
		for _, p := range parts {
			if on && p.Name == name {
				return p
			}
		}
		t.Fatal(name, parts)
		return Part{}
	}
	t.Setenv("PATH", store.Bin(s.Home)+":"+real)
	if p := state("Claude Code"); !p.OK {
		t.Error(p)
	}
	if p := state("Codex"); !p.OK {
		t.Error(p)
	}
	if p := state("Helper"); p.OK {
		t.Error(p)
	}
	t.Setenv("PATH", real+":"+store.Bin(s.Home))
	if p := state("Claude Code"); p.OK || !strings.Contains(p.State, "first") {
		t.Error(p)
	}
	os.Remove(s.Codex)
	if p := state("Codex"); p.OK {
		t.Error(p)
	}
}

func TestFiles(t *testing.T) {
	s, _ := fresh(t)
	s.Home = "/Users/it's <me>"
	cmd := exec.Command("/bin/zsh", "-fc", `PATH=/bin; `+s.line()+"\n"+s.line()+"\nprint -r -- $PATH")
	if out, err := cmd.Output(); err != nil || string(out) != "/Users/it's <me>/.permit/bin:/bin\n" {
		t.Errorf("%q %v", out, err)
	}
	cmd = exec.Command("/usr/bin/plutil", "-convert", "json", "-o", "-", "-")
	cmd.Stdin = strings.NewReader(string(s.plist()))
	if out, err := cmd.Output(); err != nil || !strings.Contains(string(out), session.Label) || !strings.Contains(string(out), "helper.log") {
		t.Errorf("%s %v", out, err)
	}
	if text := Requirements(); !strings.HasPrefix(text, codexMark) || !strings.Contains(text, `deny_read = ["~/.aws", "~/.permit/state"]`) || strings.Count(text, `"""`) != 2 {
		t.Error(text)
	}
}
