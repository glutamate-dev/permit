package settings

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/glutamate-dev/permit/internal/aws"
)

// Use the nearest operator-saved scope inside a Git checkout. Only a host
// approval can opt into further restrictions from that directory.
func LaunchScope(home, cwd string) (aws.Scope, error) {
	s, review, err := ReviewCheckout(home, cwd)
	if err != nil {
		return aws.Scope{}, err
	}
	if review.Changed() {
		return aws.Scope{}, ErrChanged
	}
	if review.Project {
		project, err := ReadProject(review.dir)
		if err != nil {
			return aws.Scope{}, err
		}
		requested := project.Apply(s)
		if !requested.Within(s) {
			return aws.Scope{}, ErrProjectChanged
		}
		return requested, nil
	}
	return s, nil
}

// Bind settings to one physical checkout. Never read policy from the worktree.
func Checkout(home, cwd string, save *aws.Scope) (aws.Scope, error) {
	return SaveOrRead(home, cwd, save, false)
}

func SaveOrRead(home, cwd string, save *aws.Scope, createOnly bool) (aws.Scope, error) {
	return saveOrRead(home, cwd, save, createOnly, false)
}

func SaveProject(home, cwd string, save aws.Scope, createOnly bool) (aws.Scope, error) {
	project, err := ReadProject(cwd)
	if err != nil || project.Apply(save) != save {
		return aws.Scope{}, ErrProjectChanged
	}
	return saveOrRead(home, cwd, &save, createOnly, true)
}

func saveOrRead(home, cwd string, save *aws.Scope, createOnly, project bool) (aws.Scope, error) {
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
		data, err := encodeSelection(*save, "checkout", project)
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
	if err == nil && r.Project {
		return aws.Scope{}, ErrProjectSetup
	}
	if err == nil && r.Changed() {
		return aws.Scope{}, ErrChanged
	}
	return s, err
}

var ErrNoSettings = errors.New("no AWS scope for this directory. Run permit setup")

var ErrProjectSetup = errors.New("project rules enabled · use permit setup --project in the approved directory")
var ErrProjectChanged = errors.New("project rules changed beyond approval · run permit rules --project --diff and permit setup --project in the approved directory")
