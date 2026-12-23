package session

import (
	"os"
	"path/filepath"

	"github.com/glutamate-dev/permit/internal/kube"
)

var KubectlPaths = []string{"/opt/homebrew/bin/kubectl", "/usr/local/bin/kubectl"}

func KubePaths(home string) ([]string, error) {
	paths := append([]string{filepath.Join(home, ".kube"), filepath.Join(home, ".kube", "config")}, KubectlPaths...)
	// Protect additional active configs even when reusing an older grant.
	for _, path := range filepath.SplitList(os.Getenv("KUBECONFIG")) {
		if path != "" {
			abs, err := filepath.Abs(path)
			if err != nil {
				return nil, kube.ErrConfig
			}
			paths = append(paths, abs)
		}
	}
	return paths, nil
}
