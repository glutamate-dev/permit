package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/glutamate-dev/permit/internal/aws"
)

// Project is an untrusted AWS setup suggestion. It cannot supply an identity
// or be passed to the broker as a grant.
type Project struct {
	Cluster, Deny string
}

func (p Project) Apply(s aws.Scope) aws.Scope {
	s.Cluster, s.Deny = p.Cluster, p.Deny
	return s
}

const ProjectFile = ".permit.json"
const maxProject = 16 << 10

var ErrNoProject = errors.New("missing .permit.json in the selected directory")
var errProject = errors.New("invalid .permit.json · expected version 1, cluster and optional deny list")

// A file written for a narrower preset must never pass as full read access.
var errPreset = errors.New(".permit.json selects a preset that no longer exists. Agents may now run every read. Remove \"preset\", list what to exclude in \"deny\" and run permit setup --project")

// Read only from the selected directory. Never resolve a repository
// symlink or include untrusted input in errors.
func ReadProject(dir string) (Project, error) {
	f, err := os.OpenFile(filepath.Join(dir, ProjectFile), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return Project{}, ErrNoProject
	}
	if err != nil {
		return Project{}, errors.New("cannot open .permit.json · use a regular file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !singleProjectFile(info) || info.Size() > maxProject {
		return Project{}, errProject
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxProject+1))
	if err != nil || len(raw) > maxProject || !utf8.Valid(raw) {
		return Project{}, errProject
	}
	return parseProject(raw)
}

func parseProject(raw []byte) (Project, error) {
	// Struct decoding alone accepts duplicate keys and case aliases.
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return Project{}, errProject
	}
	var version int
	var preset, cluster string
	var deny []string
	seen := map[string]bool{}
	for d.More() {
		t, err := d.Token()
		key, ok := t.(string)
		if err != nil || !ok || seen[key] {
			return Project{}, errProject
		}
		seen[key] = true
		switch key {
		case "version":
			err = d.Decode(&version)
		case "preset":
			err = d.Decode(&preset)
		case "cluster":
			err = d.Decode(&cluster)
		case "deny":
			err = d.Decode(&deny)
			if deny == nil {
				return Project{}, errProject
			}
		default:
			return Project{}, errProject
		}
		if err != nil {
			return Project{}, errProject
		}
	}
	if t, err := d.Token(); err != nil || t != json.Delim('}') || d.Decode(new(any)) != io.EOF ||
		version != 1 || cluster == "" {
		return Project{}, errProject
	}
	if seen["preset"] && preset != "aws-reads" {
		return Project{}, errPreset
	}
	for _, id := range deny {
		if id == "" || strings.Contains(id, ",") {
			return Project{}, errProject
		}
	}
	s, err := aws.Selection(cluster, strings.Join(deny, ","))
	if err != nil {
		return Project{}, errProject
	}
	return Project{Cluster: s.Cluster, Deny: s.Deny}, nil
}

// A second hard link would leave a writable name outside the path rule.
func singleProjectFile(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return info.Mode().IsRegular() && ok && stat.Nlink == 1
}

// ProjectPaths reserves the launch directory's file even before creation.
// Include enclosing project files up to the nearest worktree boundary, since
// temporary and cache directories may be writable outside the workspace.
func ProjectPaths(home, workspace string) ([]string, error) {
	var paths []string
	for dir := workspace; dir != home && dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		path := filepath.Join(dir, ProjectFile)
		info, err := os.Lstat(path)
		if err == nil && !singleProjectFile(info) || err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("cannot protect .permit.json · expected a regular file with one link")
		}
		_, gitErr := os.Lstat(filepath.Join(dir, ".git"))
		if gitErr != nil && !errors.Is(gitErr, os.ErrNotExist) {
			return nil, errors.New("cannot verify project boundary")
		}
		if dir == workspace || err == nil || gitErr == nil {
			paths = append(paths, path)
		}
		if gitErr == nil {
			break
		}
	}
	return paths, nil
}

type ProjectComparison struct {
	Review
	RequiresApproval bool
}

// ProjectReview compares against the approval at this exact directory.
// Never preselect an identity inherited from an enclosing checkout.
func ProjectReview(home, cwd string, project Project) (aws.Scope, ProjectComparison, error) {
	if err := CheckDir(home, false); errors.Is(err, os.ErrNotExist) {
		return aws.Scope{}, ProjectComparison{}, ErrNoSettings
	} else if err != nil {
		return aws.Scope{}, ProjectComparison{}, err
	}
	dir, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return aws.Scope{}, ProjectComparison{}, err
	}
	s, review, err := reviewScope(checkoutPath(home, dir))
	if err != nil {
		return aws.Scope{}, ProjectComparison{}, err
	}
	requested := project.Apply(s)
	needsApproval := !review.Project || review.Changed() || !requested.Within(s)
	review.Current = requested.Rules("checkout")
	return s, ProjectComparison{Review: review, RequiresApproval: needsApproval}, nil
}
