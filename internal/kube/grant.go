package kube

import (
	"errors"
	"path/filepath"
	"regexp"
	"time"

	"github.com/glutamate-dev/permit/internal/policy"
)

var ContextName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.:@/+\-]{0,255}$`)

type Grant struct {
	Name        string
	Created     time.Time
	Context     string
	Namespace   string
	Logs        bool
	ConfigFiles []string
	Fingerprint string
}

func (g Grant) Valid() bool {
	if !policy.GrantName.MatchString(g.Name) || g.Created.IsZero() || !ContextName.MatchString(g.Context) || !Label.MatchString(g.Namespace) || !policy.DigestPattern.MatchString(g.Fingerprint) || len(g.ConfigFiles) == 0 {
		return false
	}
	for _, path := range g.ConfigFiles {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(filepath.SplitList(path)) != 1 {
			return false
		}
	}
	return true
}

var ErrConfig = errors.New("Check the trusted kubeconfig, HTTPS cluster and named user. Use absolute config paths outside the workspace")
