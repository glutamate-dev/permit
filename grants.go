package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

var errGrant = errors.New("expected a private, valid grant. Check the name and permissions")
var grantName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)

// Grants are independent of checkout discovery. Never replace a grant used
// elsewhere under the same name.
func grantFile(home, kind, name string) (string, error) {
	dir := settingsDir(home)
	st, err := os.Lstat(dir)
	if !grantName.MatchString(kind) || !grantName.MatchString(name) || err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return "", errGrant
	}
	return filepath.Join(dir, kind+"-"+name+".json"), nil
}

func grantNames(home, kind string) ([]string, error) {
	dir := settingsDir(home)
	st, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, errGrant
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, errGrant
	}
	var names []string
	for _, e := range entries {
		name, ok := strings.CutPrefix(e.Name(), kind+"-")
		if !ok || !strings.HasSuffix(name, ".json") {
			continue
		}
		name = strings.TrimSuffix(name, ".json")
		if grantName.MatchString(name) {
			names = append(names, name)
		}
	}
	return names, nil
}

func writeGrant(home, kind, name string, g any) error {
	if err := os.MkdirAll(settingsDir(home), 0700); err != nil {
		return errGrant
	}
	path, err := grantFile(home, kind, name)
	if err != nil {
		return err
	}
	data, err := json.Marshal(g)
	if err != nil || len(data) > 65536 {
		return errGrant
	}
	tmp, err := os.CreateTemp(settingsDir(home), "grant-")
	if err != nil {
		return errGrant
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if tmp.Close() != nil || err != nil {
		return errGrant
	}
	if err = os.Link(tmp.Name(), path); errors.Is(err, os.ErrExist) {
		return fmt.Errorf("Grant already exists. Review it with permit %s show %s or choose a new name", kind, name)
	}
	return err
}

func readGrant(home, kind, name string, g any) error {
	path, err := grantFile(home, kind, name)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return errGrant
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return errGrant
	}
	data, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(data) > 65536 || json.Unmarshal(data, g) != nil {
		return errGrant
	}
	return nil
}
