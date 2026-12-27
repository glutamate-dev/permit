// Package settings reads operator-approved state outside the workspace.
// Permit v1 deliberately does not interpret prototype data.
package settings

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/git"
	"github.com/glutamate-dev/permit/internal/kube"
	"github.com/glutamate-dev/permit/internal/policy"
)

var ErrChanged = errors.New("Approved rules changed. Review permit rules --diff and explicitly save the scope or recreate the grant")

type selection interface{ Rules(string) policy.Snapshot }

type approval struct {
	Schema        int
	Configuration json.RawMessage
	Accepted      policy.Snapshot
	Digest        string
	Project       bool `json:",omitempty"`
}

type Review struct {
	Accepted policy.Snapshot
	Current  policy.Snapshot
	Project  bool
	dir      string
	digest   string // the saved approval, including its private configuration
}

func (r Review) Changed() bool {
	return r.Accepted.Scope != r.Current.Scope || r.Accepted.Digest() != r.Current.Digest()
}

func (a approval) digest() string {
	a.Digest = ""
	data, err := json.Marshal(a)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func encodeApproval(g selection, source string) ([]byte, error) {
	return encodeSelection(g, source, false)
}

func encodeSelection(g selection, source string, project bool) ([]byte, error) {
	raw, err := json.Marshal(g)
	if err != nil || len(raw) > 65536 {
		return nil, policy.ErrGrant
	}
	a := approval{Project: project, Schema: policy.Schema, Configuration: raw, Accepted: g.Rules(source)}
	a.Digest = a.digest()
	data, err := json.Marshal(a)
	if err != nil || len(data) >= maxApproval || a.Digest == "" || !a.Accepted.Valid() {
		return nil, policy.ErrGrant
	}
	return data, nil
}

// The two revisions may be compared without letting an outdated grant
// authorize a request. Invalid or unversioned files never reach this path.
func decodeApproval(raw []byte, target selection, source string) (Review, error) {
	var a approval
	if bounded.DecodeJSON(raw, &a) != nil || a.Schema != policy.Schema || a.Project && source != "checkout" ||
		!a.Accepted.Valid() || a.Accepted.Scope.Source != source || a.Digest == "" || a.Digest != a.digest() ||
		len(a.Configuration) > 65536 || bounded.DecodeJSON(a.Configuration, target) != nil {
		return Review{}, policy.ErrGrant
	}
	return Review{Accepted: a.Accepted, Current: target.Rules(source), Project: a.Project, digest: a.Digest}, nil
}

const maxApproval = 256 << 10

// Publish only complete private files. A first-run checkout, named grant
// or review must never replace another process's concurrent approval.
func publish(path string, data []byte, createOnly bool) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "pending-")
	if err != nil {
		return policy.ErrGrant
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if tmp.Close() != nil || err != nil {
		return policy.ErrGrant
	}
	if createOnly {
		return os.Link(tmp.Name(), path)
	}
	return os.Rename(tmp.Name(), path)
}

func privateData(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > limit {
		return nil, policy.ErrGrant
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, policy.ErrGrant
	}
	return raw, nil
}

func Root(home string) string { return filepath.Join(home, "Library", "Application Support", "Permit") }
func Dir(home string) string  { return filepath.Join(Root(home), "v1") }

func CheckDir(home string, create bool) error {
	for _, dir := range []string{Root(home), Dir(home)} {
		if create {
			if err := os.MkdirAll(dir, 0700); err != nil {
				return err
			}
		}
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
			return errors.New("expected a private Permit settings directory")
		}
	}
	return nil
}

func checkoutPath(home, root string) string {
	return filepath.Join(Dir(home), fmt.Sprintf("%x.json", sha256.Sum256([]byte(root))))
}

func reviewScope(path string) (aws.Scope, Review, error) {
	var s aws.Scope
	raw, err := privateData(path, maxApproval)
	if errors.Is(err, os.ErrNotExist) {
		return s, Review{}, ErrNoSettings
	}
	if err != nil {
		return s, Review{}, err
	}
	r, err := decodeApproval(raw, &s, "checkout")
	if err != nil || s.ValidateLocal() != nil {
		return aws.Scope{}, Review{}, errors.New("invalid local settings")
	}
	return s, r, nil
}

func ReviewCheckout(home, cwd string) (aws.Scope, Review, error) {
	if err := CheckDir(home, false); errors.Is(err, os.ErrNotExist) {
		return aws.Scope{}, Review{}, ErrNoSettings
	} else if err != nil {
		return aws.Scope{}, Review{}, err
	}
	root, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return aws.Scope{}, Review{}, err
	}
	for dir := root; dir != home && dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		s, review, err := reviewScope(checkoutPath(home, dir))
		if !errors.Is(err, ErrNoSettings) {
			review.dir = dir
			return s, review, err
		}
		// Permissions and scope always come from the same directory.
		if _, err := os.Lstat(accessPath(home, dir)); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return aws.Scope{}, Review{}, err
		}
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return aws.Scope{}, Review{}, err
		}
	}
	return aws.Scope{}, Review{}, ErrNoSettings
}

// ReviewGrant also works after a rule revision changes. Callers must use
// LoadGit, LoadKube or LoadDatabase to obtain authority for execution.
func ReviewGrant(home, kind, name string) (Review, error) {
	var g namedGrant
	switch kind {
	case "kubectl":
		g = &kube.Grant{}
	case "git":
		g = &git.Grant{}
	case "mysql", "redshift":
		g = &database.Grant{}
	default:
		return Review{}, policy.ErrGrant
	}
	return readSelection(home, kind, name, g)
}

func readSelection(home, kind, name string, g namedGrant) (Review, error) {
	path, err := GrantFile(home, kind, name)
	if err != nil {
		return Review{}, err
	}
	data, err := privateData(path, maxApproval)
	if err != nil {
		return Review{}, policy.ErrGrant
	}
	r, err := decodeApproval(data, g, "grant")
	if err != nil || !g.Valid() || r.Current.Scope.Grant != name {
		return Review{}, policy.ErrGrant
	}
	if db, ok := g.(*database.Grant); ok && (string(db.Kind()) != kind || !db.Pinned()) {
		return Review{}, policy.ErrGrant
	}
	return r, nil
}
