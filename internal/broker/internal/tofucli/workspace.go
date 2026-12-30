// Package tofucli runs OpenTofu on configuration that nobody has reviewed yet.
// It works on a private copy, and the program can reach only that copy, the
// approved providers and AWS.
package tofucli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/glutamate-dev/permit/internal/tofu"
)

const (
	LockFile = ".terraform.lock.hcl"
	// override sorts after every accepted file name, so its backend wins.
	override = "~permit_override.tf.json"

	maxFiles = 5000
	maxBytes = 64 << 20
)

// Source is a directory of OpenTofu files in a checkout. The checkout is
// writable for the agent, so nothing in it is trusted.
type Source struct {
	Checkout string // physical path
	Dir      string // relative to the checkout
	// Lock is the SHA-256 of the approved lock file. It fixes the providers.
	Lock string
	// Backend is the approved place of the state. It replaces whatever the
	// configuration names.
	Backend tofu.Backend
	// Workspace is the approved name below that place.
	Workspace string
}

// Workspace is the private copy. Close removes it with everything in it.
type Workspace struct {
	root      string // physical path
	dir       string // the copied Source.Dir
	providers []string
	tool      Tool
	backend   tofu.Backend
	name      string // the OpenTofu workspace
	locked    bool   // the source has a lock file

	// Tag goes into the user agent that CloudTrail records.
	Tag string

	// Tests answer for AWS with these.
	dial  func(ctx context.Context, network, address string) (net.Conn, error)
	extra []string
}

func (w *Workspace) path(name string) string { return filepath.Join(w.root, name) }

func (w *Workspace) Close() error { return os.RemoveAll(w.root) }

// Open copies the source into a new directory below parent, which must be out
// of reach for agents.
func Open(parent string, tool Tool, src Source) (_ *Workspace, err error) {
	if parent, err = filepath.EvalSymlinks(parent); err != nil {
		return nil, err
	}
	root, err := os.MkdirTemp(parent, "")
	if err != nil {
		return nil, err
	}
	w := &Workspace{root: root, tool: tool, backend: src.Backend, name: src.Workspace}
	defer func() {
		if err != nil {
			w.Close()
		}
	}()
	// Providers listen on a socket here. macOS limits the length of its path.
	if len(w.path("t/plugin0000000000")) > 103 {
		return nil, errors.New("the path of Permit's private directory is too long to run OpenTofu")
	}
	for _, name := range []string{"work", "plugins", "home", "t", "bin", "held"} {
		if err = os.Mkdir(w.path(name), 0700); err != nil {
			return nil, err
		}
	}
	if !filepath.IsLocal(src.Dir) {
		return nil, errors.New("the OpenTofu directory must be inside the checkout")
	}
	from, err := os.OpenRoot(src.Checkout)
	if err != nil {
		return nil, err
	}
	defer from.Close()
	w.dir = filepath.Join(w.path("work"), src.Dir)
	c := copier{from: from, to: w.path("work")}
	if err = c.tree(src.Dir); err != nil {
		return nil, err
	}
	if err = c.modules(src.Dir); err != nil {
		return nil, err
	}
	if err = w.checkNames(); err != nil {
		return nil, err
	}
	if err = w.checkLock(src.Lock); err != nil {
		return nil, err
	}
	if w.providers, err = copyProviders(filepath.Join(src.Checkout, src.Dir, ".terraform", "providers"), w.path("plugins")); err != nil {
		return nil, err
	}
	if tool.Path != "" {
		if err = clone(tool.Path, w.path("held/tofu")); err != nil {
			return nil, err
		}
		if err = os.Chmod(w.path("held/tofu"), 0700); err != nil {
			return nil, err
		}
	}
	return w, w.writeBackend()
}

type copier struct {
	from  *os.Root
	to    string
	files int
	bytes int64
}

// skipped names hold no configuration. State and saved plans contain secrets.
func skipped(name string) bool {
	return name == ".git" || name == ".terraform" || strings.HasSuffix(name, ".tfstate") || strings.Contains(name, ".tfstate.") || strings.HasSuffix(name, ".tfplan")
}

// tree copies a directory. Links to files are followed within the checkout
// only, which os.Root enforces.
func (c *copier) tree(dir string) error {
	return fs.WalkDir(c.from.FS(), filepath.ToSlash(dir), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("cannot copy the OpenTofu files: %w", err)
		}
		if path != filepath.ToSlash(dir) && skipped(d.Name()) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(c.to, path), 0700)
		}
		return c.file(path)
	})
}

func (c *copier) file(path string) error {
	info, err := c.from.Stat(path)
	if err != nil {
		return fmt.Errorf("cannot copy %s. Links must stay inside the checkout", path)
	}
	if info.IsDir() {
		return fmt.Errorf("cannot copy %s. Linked directories are not supported", path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("cannot copy %s. It is not a regular file", path)
	}
	in, err := c.from.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(filepath.Join(c.to, path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, fs.ErrExist) {
		return nil // shared by two modules
	} else if err != nil {
		return err
	}
	defer out.Close()
	c.files++
	n, err := io.Copy(out, io.LimitReader(in, maxBytes-c.bytes+1))
	c.bytes += n
	if err != nil {
		return err
	}
	if c.files > maxFiles || c.bytes > maxBytes {
		return fmt.Errorf("the OpenTofu directory holds more than %d files or %d MB. Point the target at a directory with configuration only", maxFiles, maxBytes>>20)
	}
	return out.Close()
}

// modules copies the modules that "tofu init" installed. They are as
// untrusted as the rest and become part of the same reviewed plan.
func (c *copier) modules(dir string) error {
	list := filepath.Join(dir, ".terraform", "modules", "modules.json")
	in, err := c.from.Open(list)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	defer in.Close()
	var installed struct{ Modules []struct{ Dir string } }
	data, err := io.ReadAll(io.LimitReader(in, 4<<20))
	if err != nil || json.Unmarshal(data, &installed) != nil {
		return errors.New("cannot read the list of installed modules. Run tofu init again")
	}
	if err := os.MkdirAll(filepath.Join(c.to, dir, ".terraform", "modules"), 0700); err != nil {
		return err
	}
	if err := c.file(list); err != nil {
		return err
	}
	for _, m := range installed.Modules {
		path := filepath.Join(dir, filepath.FromSlash(m.Dir))
		if !filepath.IsLocal(path) {
			return errors.New("a module is outside the checkout. Permit runs only modules inside it")
		}
		if path == filepath.Clean(dir) {
			continue
		}
		if _, err := os.Stat(filepath.Join(c.to, path)); err == nil {
			continue
		}
		if err := c.tree(path); err != nil {
			return err
		}
	}
	return nil
}

// checkNames refuses names that could replace or follow Permit's own override.
func (w *Workspace) checkNames() error {
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		return err
	}
	config := false
	for _, e := range entries {
		if e.Name() >= "~" {
			return fmt.Errorf("rename %q. Names of OpenTofu files must start with a letter, digit or ordinary punctuation", e.Name())
		}
		for _, suffix := range []string{".tf", ".tofu", ".tf.json", ".tofu.json"} {
			config = config || strings.HasSuffix(e.Name(), suffix)
		}
	}
	if !config {
		return errors.New("no OpenTofu files in this directory")
	}
	return nil
}

var ErrLockChanged = errors.New("the provider lock file differs from the approved one. Review it with permit setup --project")

func (w *Workspace) checkLock(want string) error {
	data, err := os.ReadFile(filepath.Join(w.dir, LockFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	w.locked = err == nil
	if Digest(data) != want {
		return ErrLockChanged
	}
	return nil
}

// Digest identifies the content of a lock file. A missing one counts as empty.
func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// copyProviders takes the packages that "tofu init" installed. OpenTofu checks
// each one against the approved lock file before it runs, so a changed package
// stops there. Copying first means that it cannot change after the check.
func copyProviders(from, to string) ([]string, error) {
	// HOST/NAMESPACE/TYPE/VERSION/PLATFORM. The last one can link to a cache.
	packages, err := filepath.Glob(filepath.Join(from, "*", "*", "*", "*", platform))
	if err != nil {
		return nil, err
	}
	var programs []string
	for _, dir := range packages {
		rel, err := filepath.Rel(from, dir)
		if err != nil {
			return nil, err
		}
		target := filepath.Join(to, rel)
		if err := os.MkdirAll(target, 0700); err != nil {
			return nil, err
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if !e.Type().IsRegular() {
				return nil, errors.New("a provider package holds something other than files. Run tofu init again")
			}
			out := filepath.Join(target, e.Name())
			if err := clone(filepath.Join(dir, e.Name()), out); err != nil {
				return nil, err
			}
			if strings.HasPrefix(e.Name(), "terraform-provider-") {
				programs = append(programs, out)
			}
		}
	}
	return programs, nil
}

// clone shares the data on APFS, since provider programs are large.
func clone(from, to string) error {
	if share(from, to) == nil {
		return nil
	}
	in, err := os.OpenFile(from, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Close()
}

func (w *Workspace) writeBackend() error {
	data, err := json.Marshal(map[string]any{"terraform": map[string]any{"backend": map[string]any{w.backend.Type: w.backend.Config}}})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(w.dir, override), data, 0600)
}

// Name identifies the private copy below its parent.
func (w *Workspace) Name() string { return filepath.Base(w.root) }

// Reopen continues with a copy that Open made and Prepare finished.
func Reopen(root string, src Source) (*Workspace, error) {
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, errors.New("the files of this plan are gone. Run permit plan again")
	}
	w := &Workspace{root: root, dir: filepath.Join(root, "work", src.Dir), backend: src.Backend, name: src.Workspace, locked: true}
	if err := w.checkLock(src.Lock); err != nil {
		return nil, err
	}
	w.providers, err = filepath.Glob(filepath.Join(w.path("plugins"), "*", "*", "*", "*", platform, "terraform-provider-*"))
	return w, err
}

// Digest covers every file that OpenTofu reads as configuration.
func (w *Workspace) Digest() (string, error) {
	h := sha256.New()
	work := w.path("work")
	made := map[string]bool{"providers": true, "terraform.tfstate": true, "environment": true}
	err := filepath.WalkDir(work, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// OpenTofu records its own installation next to the modules.
		if filepath.Dir(path) == filepath.Join(w.dir, ".terraform") && made[d.Name()] {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return errors.New("unexpected file in the private copy")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(work, path)
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "%q %x\n", rel, sha256.Sum256(data))
		return nil
	})
	return hex.EncodeToString(h.Sum(nil)), err
}

// Forget removes the saved plan, which holds secrets in the clear.
func (w *Workspace) Forget() error {
	err := os.Remove(w.path("home/plan"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Unsaved returns the state that OpenTofu could not write to its place. It is
// the only record of what an apply created.
func (w *Workspace) Unsaved() (string, bool) {
	path := filepath.Join(w.dir, "errored.tfstate")
	_, err := os.Stat(path)
	return path, err == nil
}

// Answer lets a test stand in for AWS.
func (w *Workspace) Answer(dial func(ctx context.Context, network, address string) (net.Conn, error), env ...string) {
	w.dial, w.extra = dial, env
}
