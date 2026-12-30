package testfixture

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
)

const Service = `{"services":[{"clusterArn":"cluster/demo","serviceName":"api","status":"ACTIVE","desiredCount":4,"runningCount":1,"pendingCount":3,"deployments":[{"status":"PRIMARY","runningCount":0,"rolloutState":"FAILED"}]}]}`

func Read(args ...string) ([]byte, error) {
	const prefix = "arn:aws:ecs:eu-central-1:000000000000:"
	// Compiled reads join an option with its value and bound the items.
	switch strings.NewReplacer("--cluster=", "--cluster ", " --max-items=1000", "", " "+prefix+"service/demo/", " ", prefix+"cluster/", "").Replace(strings.Join(args, " ")) {
	case "sts get-caller-identity":
		return []byte(`{"Account":"000000000000"}`), nil
	case "ecs list-clusters":
		return []byte(`{"clusterArns":["` + prefix + `cluster/demo"]}`), nil
	case "ecs list-services --cluster demo":
		return []byte(`{"serviceArns":["` + prefix + `service/demo/api"]}`), nil
	case "ecs describe-services --cluster demo --services api":
		return []byte(Service), nil
	}
	return nil, errors.New("unexpected fixture request")
}

func Journal(t *testing.T, home string) *audit.Journal {
	t.Helper()
	j, err := audit.Start(home, "/private/repo", "codex", Scope)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { j.File.Close() })
	return j
}

func Sessions(t *testing.T, home string) audit.Report {
	t.Helper()
	r, err := audit.ReadActivity(home, time.Now().Add(-time.Hour), false)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

var Scope = aws.Scope{Profile: "test", Account: "000000000000", Region: "eu-central-1", Cluster: "demo"}

func SaveScope(t *testing.T, home string, s aws.Scope) string {
	t.Helper()
	cwd := t.TempDir()
	if _, err := settings.Checkout(home, cwd, &s); err != nil {
		t.Fatal(err)
	}
	return cwd
}

// Resolve as the launcher does. macOS temporary directories are symlinks.
func PhysicalDir(t *testing.T, elem ...string) string {
	t.Helper()
	dir := filepath.Join(append([]string{t.TempDir()}, elem...)...)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func ScopedJournal(t *testing.T, home, provider string, snap policy.Snapshot) *audit.Journal {
	t.Helper()
	info := audit.SessionInfo{Provider: provider, Agent: "codex", Effective: audit.Evidence(snap)}
	if provider == "" {
		info.Account, info.Region = "0000", snap.Scope.Region
	}
	j, err := audit.OpenSession(home, "/private/repo", info)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { j.File.Close() })
	return j
}
