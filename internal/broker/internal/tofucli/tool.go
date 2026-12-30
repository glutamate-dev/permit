package tofucli

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

const platform = runtime.GOOS + "_" + runtime.GOARCH

// Tool is one installed OpenTofu program.
type Tool struct{ Path, Version string }

var versionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// Find returns the newest OpenTofu on this Mac. Version managers put a program
// on PATH that reads the wanted version from the checkout and may download it,
// so the choice would be the agent's. Permit takes the real program behind it.
func Find(ctx context.Context, home string) (Tool, error) {
	managed, _ := filepath.Glob(filepath.Join(home, ".tenv", "OpenTofu", "*", "tofu"))
	paths := append([]string{"/opt/homebrew/bin/tofu", "/usr/local/bin/tofu"}, managed...)
	return find(ctx, paths)
}

func find(ctx context.Context, paths []string) (Tool, error) {
	var found []Tool
	for _, path := range paths {
		path, err := filepath.EvalSymlinks(path)
		if err != nil || strings.Contains(path, "/Cellar/tenv/") || strings.Contains(path, "/Cellar/tofuenv/") {
			continue
		}
		version, err := versionOf(ctx, path)
		if err == nil {
			found = append(found, Tool{path, version})
		}
	}
	if len(found) == 0 {
		return Tool{}, errors.New("OpenTofu is not installed. Install it with brew install opentofu")
	}
	slices.SortStableFunc(found, func(a, b Tool) int { return compareVersions(b.Version, a.Version) })
	return found[0], nil
}

func versionOf(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "version", "-json")
	cmd.Dir = "/"
	cmd.Env = []string{"HOME=/var/empty", "PATH=", "CHECKPOINT_DISABLE=1"}
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	var v struct {
		Version string `json:"terraform_version"`
	}
	if err != nil || json.Unmarshal(out, &v) != nil || !versionPattern.MatchString(v.Version) {
		return "", errors.New("not a released OpenTofu")
	}
	return v.Version, nil
}

func compareVersions(a, b string) int {
	number := func(v string) []int {
		var parts []int
		for _, p := range strings.Split(v, ".") {
			n, _ := strconv.Atoi(p)
			parts = append(parts, n)
		}
		return parts
	}
	return slices.Compare(number(a), number(b))
}
