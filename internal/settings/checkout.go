package settings

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/glutamate-dev/permit/internal/aws"
)

// Use the nearest operator-saved scope inside a Git checkout. Never read
// repository config or follow a worktree's .git file into another checkout.
func LaunchScope(home, cwd string) (aws.Scope, error) {
	s, review, err := ReviewCheckout(home, cwd)
	if err == nil && review.Changed() {
		return aws.Scope{}, ErrChanged
	}
	return s, err
}

// Bind settings to one physical checkout. Never read policy from the worktree.
func Checkout(home, cwd string, save *aws.Scope) (aws.Scope, error) {
	return SaveOrRead(home, cwd, save, false)
}

func SaveOrRead(home, cwd string, save *aws.Scope, createOnly bool) (aws.Scope, error) {
	var s aws.Scope
	root, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return s, err
	}
	if save != nil && save.ValidateLocal() != nil {
		return s, errors.New("invalid local scope")
	}
	if err = CheckDir(home, save != nil); errors.Is(err, os.ErrNotExist) {
		return s, ErrNoSettings
	} else if err != nil {
		return s, err
	}
	path := checkoutPath(home, root)
	if save != nil {
		data, err := encodeApproval(*save, "checkout")
		if err != nil {
			return s, err
		}
		if err := publish(path, append(data, '\n'), createOnly); err != nil {
			return s, err
		}
		return *save, nil
	}
	return readScope(path)
}

func readScope(path string) (aws.Scope, error) {
	s, r, err := reviewScope(path)
	if err == nil && r.Changed() {
		return aws.Scope{}, ErrChanged
	}
	return s, err
}

var ErrNoSettings = errors.New("no AWS scope for this directory. Run permit setup")
