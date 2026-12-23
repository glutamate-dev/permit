package settings

import (
	"fmt"
	"io"
	"os"

	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/policy"
)

func DatabasePath(k database.Kind, home, name string) (string, error) {
	return GrantFile(home, string(k), name)
}

func ListDatabase(k database.Kind, home string, w io.Writer) error {
	names, err := GrantNames(home, string(k))
	if err != nil {
		return err
	}
	for _, name := range names {
		g, err := LoadDatabase(k, home, name)
		if err != nil {
			continue
		}
		if _, err = fmt.Fprintf(w, "%s · %s/%s · %s · …%s · %d relations\n", g.Name, g.TargetName(), g.Database, g.AWS.Region, g.AWS.Account[8:], len(g.Views)); err != nil {
			return err
		}
	}
	return nil
}

func RevokeDatabase(k database.Kind, home, name string) error {
	path, err := DatabasePath(k, home, name)
	if err != nil {
		return err
	}
	if _, err = ReviewGrant(home, string(k), name); err != nil {
		return err
	}
	return os.Remove(path)
}

func SaveDatabase(home string, g database.Grant) error {
	if !g.Pinned() {
		return policy.ErrGrant
	}
	return saveGrant(home, string(g.Kind()), g.Name, g)
}

func LoadDatabase(k database.Kind, home, name string) (database.Grant, error) {
	var g database.Grant
	if err := loadGrant(home, string(k), name, &g); err != nil {
		return database.Grant{}, err
	}
	return g, nil
}
