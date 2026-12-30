// Package install adds Permit's protection to a Mac and removes it again. It
// touches nothing that it did not add.
package install

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/guide"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/store"
)

// System is the Mac to change. Tests use another one.
type System struct {
	Home, Program, Shell string
	Codex                string // the requirements file of Codex
	Exchange             string
	// Launch runs launchctl, and Root runs a command with sudo.
	Launch, Root func(args ...string) error
	HasCodex     bool
}

func Here() (System, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return System{}, err
	}
	program, err := program()
	run := func(name string, first ...string) func(...string) error {
		return func(args ...string) error {
			cmd := exec.Command(name, append(first, args...)...)
			cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stderr, os.Stderr
			return cmd.Run()
		}
	}
	quiet := func(args ...string) error { return exec.Command("/bin/launchctl", args...).Run() }
	return System{Home: home, Program: program, Shell: os.Getenv("SHELL"), Codex: "/etc/codex/requirements.toml", Exchange: ipc.Dir(home),
		Launch: quiet, Root: run("/usr/bin/sudo", "-p", "Password for this Mac: "), HasCodex: session.Real(home, "codex") != ""}, err
}

// program returns a path that survives an update by Homebrew.
func program() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	for _, stable := range []string{"/opt/homebrew/bin/permit", "/usr/local/bin/permit"} {
		if target, err := filepath.EvalSymlinks(stable); err == nil && target == real {
			return stable, nil
		}
	}
	return real, nil
}

func (s System) startFiles() []string {
	if filepath.Base(s.Shell) == "bash" {
		return []string{filepath.Join(s.Home, ".bashrc"), filepath.Join(s.Home, ".bash_profile")}
	}
	// Login shells rebuild PATH after .zshrc was skipped, so both are needed.
	return []string{filepath.Join(s.Home, ".zshrc"), filepath.Join(s.Home, ".zprofile")}
}

// links are the programs that start through Permit.
func (s System) links() []string {
	if s.codexState() == ours {
		return []string{"aws", "claude", "codex"}
	}
	return []string{"aws", "claude"}
}

// Added lists what On changes, for the person to read first.
func (s System) Added() [][2]string {
	short := func(path string) string { return strings.Replace(path, s.Home, "~", 1) }
	var files []string
	for _, f := range s.startFiles() {
		files = append(files, short(f))
	}
	list := [][2]string{
		{short(store.Root(s.Home)), "Permit's own files and the links aws, claude and codex"},
		{strings.Join(files, ", "), "one line each, which puts these links first on PATH"},
		{short(session.Plist(s.Home)), "a helper that runs AWS reads for agents"},
	}
	if s.HasCodex && s.codexState() != foreign {
		list = append(list, [2]string{s.Codex, "hides the AWS login from Codex, needs your password"})
	}
	return list
}

func (s System) On() error {
	if err := (store.Store{Home: s.Home}).Create(); err != nil {
		return err
	}
	if s.HasCodex && s.codexState() != foreign {
		if err := s.addCodex(); err != nil {
			return fmt.Errorf("cannot write %s: %w", s.Codex, err)
		}
	}
	if err := s.link(); err != nil {
		return err
	}
	for _, path := range s.startFiles() {
		if err := addLine(path, s.line()); err != nil {
			return err
		}
	}
	return s.addHelper()
}

// Off removes the parts in reverse order and reports everything that stays.
func (s System) Off() error {
	var errs []error
	s.Launch("bootout", domain()+"/"+session.Label)
	errs = append(errs, remove(session.Plist(s.Home)))
	for _, path := range s.startFiles() {
		errs = append(errs, removeLine(path, s.line()))
	}
	errs = append(errs, os.RemoveAll(store.Bin(s.Home)), os.RemoveAll(s.Exchange))
	if s.CodexHidden() {
		if err := s.Root("/bin/rm", s.Codex); err != nil {
			errs = append(errs, fmt.Errorf("cannot remove %s: %w", s.Codex, err))
		} else if left, err := os.ReadDir(filepath.Dir(s.Codex)); err == nil && len(left) == 0 {
			errs = append(errs, s.Root("/bin/rmdir", filepath.Dir(s.Codex)))
		}
	}
	return errors.Join(errs...)
}

func remove(path string) error {
	if err := os.Remove(path); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s System) link() error {
	bin := store.Bin(s.Home)
	if err := os.RemoveAll(bin); err != nil {
		return err
	}
	if err := os.Mkdir(bin, 0700); err != nil {
		return err
	}
	for _, name := range s.links() {
		if err := os.Symlink(s.Program, filepath.Join(bin, name)); err != nil {
			return err
		}
	}
	return nil
}

// line does nothing in a shell that has the links first already.
func (s System) line() string {
	bin := "'" + strings.ReplaceAll(store.Bin(s.Home), "'", `'\''`) + "'"
	return `case "$PATH" in ` + bin + `:*) ;; *) export PATH=` + bin + `:"$PATH" ;; esac # added by permit on, removed by permit off`
}

func addLine(path, line string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return os.WriteFile(path, []byte(line+"\n"), 0644)
	} else if err != nil {
		return err
	}
	if bytes.Contains(data, []byte(line+"\n")) {
		return nil
	}
	// Appending keeps the owner, mode and a link to another place.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString("\n" + line + "\n")
	return errors.Join(err, f.Close())
}

func removeLine(path, line string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if string(data) == line+"\n" {
		return os.Remove(path)
	}
	before, after, found := strings.Cut(string(data), "\n"+line+"\n")
	if !found {
		if before, after, found = strings.Cut(string(data), line+"\n"); !found {
			return nil
		}
	} else if after != "" && before != "" && !strings.HasSuffix(before, "\n") {
		before += "\n"
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(before + after)
	return errors.Join(err, f.Close())
}

func domain() string { return "gui/" + strconv.Itoa(os.Getuid()) }

func (s System) plist() []byte {
	text := func(v string) string {
		var out bytes.Buffer
		xml.EscapeText(&out, []byte(v))
		return "<string>" + out.String() + "</string>"
	}
	return []byte(xml.Header + `<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key>` + text(session.Label) + `
<key>ProgramArguments</key><array>` + text(s.Program) + text("helper") + `</array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>StandardErrorPath</key>` + text(filepath.Join(store.Dir(s.Home), "helper.log")) + `
</dict></plist>
`)
}

func (s System) addHelper() error {
	path := session.Plist(s.Home)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(path, s.plist(), 0644); err != nil {
		return err
	}
	s.Launch("bootout", domain()+"/"+session.Label)
	var err error
	// launchd needs a moment to forget an earlier helper.
	for range 10 {
		if err = s.Launch("bootstrap", domain(), path); err == nil {
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return fmt.Errorf("cannot start the helper: %w", err)
}

type state int

const (
	missing state = iota
	ours
	old     // from another version of Permit
	foreign // from someone else
)

const codexMark = "# Written by permit on. permit off removes it.\n"

// Requirements is the file that Codex enforces for every session on this Mac.
func Requirements() string {
	return codexMark + `
additional_developer_instructions = ` + multiline(guide.Start("codex")) + `

[permissions.filesystem]
deny_read = ["~/.aws", "~/.permit/state"]

# Codex takes the network away from approved commands as soon as a file is
# hidden. With this, an agent can ask for the network alone.
[features]
exec_permission_approvals = true
`
}

func multiline(text string) string {
	return `"""` + "\n" + strings.ReplaceAll(strings.ReplaceAll(text, `\`, `\\`), `"""`, `\"\"\"`) + `"""`
}

func (s System) codexState() state {
	data, err := os.ReadFile(s.Codex)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return missing
	case err != nil || !bytes.HasPrefix(data, []byte(codexMark)):
		return foreign
	case string(data) != Requirements():
		return old
	}
	return ours
}

// CodexHidden reports whether Codex still hides the login. Anything that
// starts with Permit's mark does, also from an earlier version.
func (s System) CodexHidden() bool {
	state := s.codexState()
	return state == ours || state == old
}

func (s System) addCodex() error {
	if s.codexState() == ours {
		return nil
	}
	// Agents cannot reach the private directory, so the file stays as written.
	tmp, err := os.CreateTemp(store.Dir(s.Home), "codex-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(Requirements())
	if err := errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Dir(s.Codex)); err != nil {
		if err := s.Root("/bin/mkdir", "-m", "755", filepath.Dir(s.Codex)); err != nil {
			return err
		}
	}
	return s.Root("/usr/bin/install", "-m", "644", tmp.Name(), s.Codex)
}

// Part is one part of the protection, for the status.
type Part struct {
	Name, State string
	OK          bool
}

// Check looks at everything that On added. It reports whether Permit is on at
// all.
func (s System) Check() (parts []Part, on bool) {
	if _, err := os.Stat(store.Bin(s.Home)); err != nil {
		return nil, false
	}
	first := func(name string) string {
		want, _ := os.Stat(store.Bin(s.Home))
		for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
			if st, err := os.Stat(filepath.Join(dir, name)); err != nil || !st.Mode().IsRegular() {
				continue
			}
			if st, err := os.Stat(dir); err == nil && os.SameFile(st, want) {
				return ""
			}
			return "this terminal finds " + filepath.Join(dir, name) + " first. Open a new terminal, or move Permit's line to the end of your shell's startup file"
		}
		return "Permit's link is not on PATH here. Open a new terminal, or run permit on again"
	}
	add := func(name, good, problem string) {
		if problem == "" {
			parts = append(parts, Part{name, good, true})
		} else {
			parts = append(parts, Part{name, problem, false})
		}
	}
	if session.Real(s.Home, "claude") != "" {
		add("Claude Code", "protected", first("claude"))
	}
	if s.HasCodex {
		problem := ""
		switch s.codexState() {
		case missing, old:
			problem = "not protected yet. Run permit on again"
		case foreign:
			problem = "not protected, because " + s.Codex + " exists already. Add the lines from permit codex-file to it"
		default:
			problem = first("codex")
		}
		add("Codex", "protected", problem)
	}
	add("aws", "agents go through Permit", first("aws"))
	problem := ""
	if !ipc.Alive(s.Exchange) {
		problem = "not running, so agents have no AWS access. Run permit on again"
	}
	add("Helper", "running", problem)
	return parts, true
}
