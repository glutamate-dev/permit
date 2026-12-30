// Package settings reads operator-approved state outside the workspace.
// Permit v2 never reads v1 approvals, switches or history.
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
	"github.com/glutamate-dev/permit/internal/policy"
)

var ErrChanged = errors.New("Approved rules changed. Review permit rules --diff and explicitly save the scope again")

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

func encodeApproval(s aws.Scope, project bool) ([]byte, error) {
	raw, err := json.Marshal(s)
	if err != nil || len(raw) > 65536 {
		return nil, policy.ErrApproval
	}
	a := approval{Project: project, Schema: policy.Schema, Configuration: raw, Accepted: s.Rules("checkout")}
	a.Digest = a.digest()
	data, err := json.Marshal(a)
	if err != nil || len(data) >= maxApproval || a.Digest == "" || !a.Accepted.Valid() {
		return nil, policy.ErrApproval
	}
	return data, nil
}

// The two revisions may be compared without letting an outdated approval
// authorize a request. Invalid or unversioned files never reach this path.
func decodeApproval(raw []byte) (aws.Scope, Review, error) {
	var a approval
	// Approvals from before the presets were removed still name one. Their
	// rules differ from the installed ones, so they need a new review.
	var saved struct {
		aws.Scope
		Preset string
	}
	if bounded.DecodeJSON(raw, &a) != nil || a.Schema != policy.Schema ||
		!a.Accepted.Valid() || a.Accepted.Scope.Source != "checkout" || a.Digest == "" || a.Digest != a.digest() ||
		len(a.Configuration) > 65536 || bounded.DecodeJSON(a.Configuration, &saved) != nil || saved.ValidateLocal() != nil {
		return aws.Scope{}, Review{}, policy.ErrApproval
	}
	return saved.Scope, Review{Accepted: a.Accepted, Current: saved.Rules("checkout"), Project: a.Project}, nil
}

const maxApproval = 256 << 10

// Publish only complete private files. A first-run checkout or a review
// must never replace another process's concurrent approval.
func publish(path string, data []byte, createOnly bool) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "pending-")
	if err != nil {
		return policy.ErrApproval
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if tmp.Close() != nil || err != nil {
		return policy.ErrApproval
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
		return nil, policy.ErrApproval
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, policy.ErrApproval
	}
	return raw, nil
}

func Root(home string) string { return filepath.Join(home, "Library", "Application Support", "Permit") }
func Dir(home string) string  { return filepath.Join(Root(home), "v2") }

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
	raw, err := privateData(path, maxApproval)
	if errors.Is(err, os.ErrNotExist) {
		return aws.Scope{}, Review{}, ErrNoSettings
	}
	if err != nil {
		return aws.Scope{}, Review{}, err
	}
	s, r, err := decodeApproval(raw)
	if err != nil {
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
