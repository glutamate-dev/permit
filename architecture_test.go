package main

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Rules, previews and rollout decisions must be testable offline. Check
// production imports only. Integration tests can use the real host bindings.
func TestPermissionDependencies(t *testing.T) {
	const project = "github.com/glutamate-dev/permit/internal/"
	dependencies := map[string][]string{
		"policy":       nil,
		"aws":          {"aws/commands", "aws/mask", "policy"},
		"aws/commands": {"policy"},
		"aws/mask":     nil,
		"changes":      {"aws", "policy"},
		"aws/ecs":      {"aws", "changes", "policy"},
		"access":       {"aws", "changes", "policy"},
		"trail":        nil,
		"tofu":         {"aws/mask", "policy"},
	}
	for pkg, allowed := range dependencies {
		t.Run(pkg, func(t *testing.T) {
			files, err := filepath.Glob(filepath.Join("internal", pkg, "*.go"))
			if err != nil || len(files) == 0 {
				t.Fatalf("cannot inspect %s: %v", pkg, err)
			}
			for _, name := range files {
				if strings.HasSuffix(name, "_test.go") {
					continue
				}
				file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
				if err != nil {
					t.Fatal(err)
				}
				for _, spec := range file.Imports {
					path, err := strconv.Unquote(spec.Path.Value)
					if err != nil {
						t.Fatal(err)
					}
					if dep, local := strings.CutPrefix(path, project); local && !slices.Contains(allowed, dep) {
						t.Errorf("%s imports %s outside its decision dependencies", name, dep)
					}
					switch path {
					case "os", "os/exec", "syscall", "net", "net/http":
						t.Errorf("%s imports %s, move host I/O to the broker", name, path)
					}
				}
			}
		})
	}
}
