package settings

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/glutamate-dev/permit/internal/git"
	"github.com/glutamate-dev/permit/internal/kube"
	"github.com/glutamate-dev/permit/internal/policy"
)

func LoadGit(home, name string) (git.Grant, error) {
	var g git.Grant
	if err := loadGrant(home, "git", name, &g); err != nil {
		return git.Grant{}, err
	}
	return g, nil
}

// Grants are independent of checkout discovery. Never replace a grant used
// elsewhere under the same name.
func GrantFile(home, kind, name string) (string, error) {
	dir := Dir(home)
	err := CheckDir(home, false)
	if !policy.GrantName.MatchString(kind) || !policy.GrantName.MatchString(name) || err != nil {
		return "", policy.ErrGrant
	}
	return filepath.Join(dir, kind+"-"+name+".json"), nil
}

func GrantNames(home, kind string) ([]string, error) {
	dir := Dir(home)
	err := CheckDir(home, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, policy.ErrGrant
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, policy.ErrGrant
	}
	var names []string
	for _, e := range entries {
		name, ok := strings.CutPrefix(e.Name(), kind+"-")
		if !ok || !strings.HasSuffix(name, ".json") {
			continue
		}
		name = strings.TrimSuffix(name, ".json")
		if policy.GrantName.MatchString(name) {
			names = append(names, name)
		}
	}
	return names, nil
}

type namedGrant interface {
	selection
	Valid() bool
}

func SaveKube(home string, g kube.Grant) error {
	return saveGrant(home, "kubectl", g.Name, g)
}

func SaveGit(home string, g git.Grant) error {
	return saveGrant(home, "git", g.Name, g)
}

func saveGrant(home, kind, name string, g namedGrant) error {
	if !g.Valid() {
		return policy.ErrGrant
	}
	data, err := encodeApproval(g, "grant")
	if err != nil {
		return err
	}
	if err = writeNew(home, kind, name, data); errors.Is(err, os.ErrExist) {
		return fmt.Errorf("Grant already exists. Review it with permit %s show %s or choose a new name", kind, name)
	}
	return err
}

// Publish a private file once, without replacing an earlier approval.
func writeNew(home, kind, name string, data []byte) error {
	if err := CheckDir(home, true); err != nil {
		return policy.ErrGrant
	}
	path, err := GrantFile(home, kind, name)
	if err != nil {
		return err
	}
	return publish(path, data, true)
}

func loadGrant(home, kind, name string, g namedGrant) error {
	review, err := readSelection(home, kind, name, g)
	if err != nil {
		return err
	}
	if review.Changed() {
		return ErrChanged
	}
	return nil
}

func LoadKube(home, name string) (kube.Grant, error) {
	var g kube.Grant
	if err := loadGrant(home, "kubectl", name, &g); err != nil {
		return kube.Grant{}, err
	}
	return g, nil
}

// Git revocation also retires the host mirror, even for an outdated rule.
func GitForRevocation(home, name string) (git.Grant, error) {
	var g git.Grant
	if _, err := readSelection(home, "git", name, &g); err != nil {
		return git.Grant{}, policy.ErrGrant
	}
	return g, nil
}
