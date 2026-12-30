package session

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/glutamate-dev/permit/internal/store"
)

// Label names the helper for launchd.
const Label = "dev.glutamate.permit"

// Plist tells launchd to run the helper.
func Plist(home string) string {
	return filepath.Join(home, "Library", "LaunchAgents", Label+".plist")
}

// params collects sandbox-exec -D arguments. Paths never become profile source.
type params []string

// A rule without a filter matches every path, so match always writes one. With
// no paths, sandbox-exec rejects the profile and nothing starts.
func (p *params) match(filter string, paths []string) string {
	var out strings.Builder
	out.WriteString("(require-any")
	for _, path := range paths {
		key := "PATH_" + strconv.Itoa(len(*p)/2)
		*p = append(*p, "-D", key+"="+path)
		out.WriteString(" (" + filter + ` (param "` + key + `"))`)
	}
	return out.String() + ")"
}

// Seatbelt returns the arguments of sandbox-exec. The profile hides the AWS
// login and protects Permit itself. Everything else works as usual, including
// writes outside the project, so that the sandbox can surround every session.
func Seatbelt(home string) ([]string, error) {
	program, err := os.Executable()
	if err != nil {
		return nil, err
	}
	hidden, err := resolve(filepath.Join(home, ".aws"), store.Dir(home))
	if err != nil {
		return nil, err
	}
	// The files inside can be links to another place.
	for _, name := range []string{"config", "credentials", "sso", "cli", "login"} {
		more, err := resolve(filepath.Join(home, ".aws", name))
		if err != nil {
			return nil, err
		}
		hidden = append(hidden, more...)
	}
	fixed, err := resolve(store.Root(home), Plist(home), program)
	if err != nil {
		return nil, err
	}
	// Rules match names. Renaming a parent would move a protected file to an
	// unprotected name.
	var parents []string
	for _, path := range slices.Concat(hidden, fixed) {
		for dir := filepath.Dir(path); dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
			parents = append(parents, dir)
		}
	}
	slices.Sort(parents)
	var p params
	pins := p.match("literal", slices.Compact(parents))
	rules := "(version 1)(allow default)" +
		"(deny file-write* " + p.match("subpath", fixed) + ")" +
		"(deny file-read* file-write* " + p.match("subpath", hidden) + ")" +
		"(deny network-outbound " + p.match("subpath", hidden) + ")" +
		"(deny file-write-unlink " + pins + ")" +
		"(deny file-write-create (require-all (vnode-type SYMLINK) " + pins + "))" +
		// Jobs and other apps would run without this profile.
		"(deny job-creation)(deny appleevent-send)"
	return append(p, "-p", rules), nil
}

// resolve returns each path as given and with its links followed, also if the
// end of it does not exist yet.
func resolve(paths ...string) ([]string, error) {
	var out []string
	for _, path := range paths {
		rest := ""
		for at := path; ; at = filepath.Dir(at) {
			real, err := filepath.EvalSymlinks(at)
			if err == nil {
				out = append(out, path, filepath.Join(real, rest))
				break
			}
			if !errors.Is(err, fs.ErrNotExist) || at == filepath.Dir(at) {
				return nil, errors.New("cannot find out where " + path + " leads, so it cannot be protected")
			}
			// A link to nowhere could lead somewhere later.
			if target, err := os.Readlink(at); err == nil {
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(at), target)
				}
				out = append(out, filepath.Join(target, rest))
			}
			rest = filepath.Join(filepath.Base(at), rest)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}
