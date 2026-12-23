package settings

import (
	"cmp"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	"github.com/glutamate-dev/permit/internal/aws"
)

var checkoutFile = regexp.MustCompile(`^[a-f0-9]{64}\.json$`)

// Suggestions only. Never consult another checkout when authorizing a read.
// Equal settings may appear in many checkouts. Preserve every scope distinction,
// including the original listing-only representation and the full role pin.
func SavedScopes(home string) []aws.Scope {
	dir := Dir(home)
	if CheckDir(home, false) != nil {
		return nil
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	seen := make(map[aws.Scope]bool)
	var out []aws.Scope
	for _, file := range files {
		if !file.Type().IsRegular() || !checkoutFile.MatchString(file.Name()) {
			continue
		}
		s, err := readScope(filepath.Join(dir, file.Name()))
		if err == nil && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b aws.Scope) int {
		return cmp.Or(cmp.Compare(a.Profile, b.Profile), cmp.Compare(a.Account, b.Account),
			cmp.Compare(a.Region, b.Region), cmp.Compare(a.Cluster, b.Cluster), cmp.Compare(a.RoleID, b.RoleID), cmp.Compare(a.Preset, b.Preset), cmp.Compare(a.Deny, b.Deny))
	})
	return out
}
