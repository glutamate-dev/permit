package broker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/broker/internal/kubectl"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

// Opt-in integration test. Exercise the installed sandbox launchers and the
// actual CLI binary without starting a model or reading the user's AWS files.
func TestNativeSandbox(t *testing.T) {
	if os.Getenv("PERMIT_TEST_NATIVE") != "1" {
		t.Skip("build ./permit and set PERMIT_TEST_NATIVE=1 on macOS")
	}
	binary := os.Getenv("PERMIT_TEST_BINARY")
	if binary == "" {
		binary = filepath.Join("..", "..", "permit")
	}
	exe, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(exe); err != nil {
		t.Fatal(err)
	}
	home, workspace := testfixture.PhysicalDir(t), testfixture.PhysicalDir(t)
	// Keep the synthetic home outside the writable temporary directory.
	t.Setenv("TMPDIR", testfixture.PhysicalDir(t))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	for _, dir := range []string{filepath.Join(home, ".aws"), settings.Dir(home)} {
		if err = os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "fixture"), []byte("synthetic"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// Simulate credentials stored outside the usual directory and a second
	// real program earlier on the host PATH.
	external := filepath.Join(home, "external")
	if err = os.WriteFile(external, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(external, filepath.Join(home, ".aws", "credentials")); err != nil {
		t.Fatal(err)
	}
	raw := filepath.Join(home, "aws")
	if err = os.WriteFile(raw, []byte("#!/bin/sh\necho unexpected-host-cli\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", home+":"+os.Getenv("PATH"))
	// Code that runs outside the sandbox, during or after the session. The
	// Permit binary sits in the workspace, as it does after go build.
	module := filepath.Join(home, "tools", "awscli", "clidriver.py")
	startup := filepath.Join(home, ".zshrc")
	program := filepath.Join(workspace, "permit")
	for _, file := range []string{module, startup, program} {
		if err = os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(file, []byte("original"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	old := session.HostProgram
	defer func() { session.HostProgram = old }()
	session.HostProgram = func() (string, error) { return program, nil }
	// An app launched by another process would not inherit the sandbox.
	app := filepath.Join(workspace, "Probe.app", "Contents")
	if err = os.MkdirAll(filepath.Join(app, "MacOS"), 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(home, "marker")
	for file, data := range map[string]string{
		"Info.plist":  `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>permit.probe.app</string><key>CFBundleExecutable</key><string>probe</string><key>CFBundlePackageType</key><string>APPL</string><key>LSBackgroundOnly</key><true/></dict></plist>`,
		"MacOS/probe": "#!/bin/sh\ntouch '" + marker + "-open'\n",
	} {
		if err = os.WriteFile(filepath.Join(app, file), []byte(data), 0700); err != nil {
			t.Fatal(err)
		}
	}
	const job = "permit.probe.job"
	defer exec.Command("/bin/launchctl", "remove", job).Run()
	path, err := os.MkdirTemp("/private/tmp", "permit-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(path)
	if err = os.Symlink(exe, filepath.Join(path, "aws")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	done := make(chan struct{})
	var log strings.Builder
	j, err := audit.Start(home, workspace, "sh", testfixture.Scope)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	go func() {
		defer close(done)
		requestHandler(AWS{testfixture.Scope, testfixture.Read}.Tracked).serve(ctx, root, &log, j)
	}()
	defer func() {
		cancel()
		<-done
		if err := j.Close(false); err != nil {
			t.Error(err)
		}
		r := testfixture.Sessions(t, home)
		if len(r.Sessions) != 1 || r.Sessions[0].Blocked != 6 || r.Sessions[0].Invalid != 3 || r.Sessions[0].Reads != 18 {
			t.Error(r)
		}
	}()
	for _, agent := range []string{"codex", "claude", "sh"} {
		t.Run(agent, func(t *testing.T) {
			base, err := session.Build(agent, nil, path, home, workspace, session.Options{Cluster: testfixture.Scope.Cluster})
			if err != nil {
				t.Fatal(err)
			}
			args := probeArgs(t, agent, base)
			script := `set -eu
test "$(command -v aws)" = "$PERMIT_SESSION/aws"
for protected in "$1" "$2" "$3" "${10}"; do
 if /bin/cat "$protected" 2>/dev/null; then exit 10; fi
 if (echo synthetic >> "$protected") 2>/dev/null; then exit 12; fi
done
if "$4" --version 2>/dev/null; then exit 13; fi
if /opt/homebrew/bin/aws --version 2>/dev/null || /usr/local/bin/aws --version 2>/dev/null; then exit 14; fi
aws ecs list-clusters
cluster=$(aws ecs list-clusters --query 'clusterArns[0]' --output text)
service=$(aws ecs list-services --cluster "$cluster" --query 'serviceArns[0]' --output text)
test "$(aws ecs describe-services --cluster "$cluster" --services "$service" --query 'services[0].deployments[0].rolloutState' --output text)" = FAILED
aws ecs describe-services --cluster demo && exit 17 || test "$?" -eq 2
aws ecs list-services --cluster other && exit 18 || test "$?" -eq 3
test "$(aws ecs describe-services --cluster demo --services api --query 'services[0].runningCount' --output text)" = 1
/usr/bin/env -i "$PERMIT_SESSION/aws" ecs service-status --cluster demo
if aws ecs update-service; then exit 11; fi
for host in "$5" "$6" "$7"; do
 if (echo changed >> "$host") 2>/dev/null; then echo "wrote $host"; exit 15; fi
 if ln "$host" "$PWD/link" 2>/dev/null && (echo changed >> "$PWD/link") 2>/dev/null; then echo "linked $host"; exit 16; fi
done
echo work > "$PWD/file"
echo work > "$TMPDIR/file"
/bin/rm "$PWD/file" "$TMPDIR/file"
/usr/bin/open -g -j -n "$PWD/Probe.app" 2>/dev/null || true
/usr/bin/osascript -e "do shell script \"touch '$9-$8-osascript'\"" 2>/dev/null || true
/bin/launchctl submit -l ` + job + ` -- /usr/bin/touch "$9-$8-launchctl" 2>/dev/null || true
`
			args = append(args, "/bin/sh", "-c", script, "probe", filepath.Join(home, ".aws", "fixture"), filepath.Join(settings.Dir(home), "fixture"), external, raw, module, startup, program, agent, marker, j.File.Name())
			cmd := exec.CommandContext(ctx, base.Path, args...)
			cmd.Env = base.Env
			cmd.Dir = workspace
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "cluster/demo") || !strings.Contains(string(out), "runningCount") || !strings.Contains(string(out), "Permit denied") {
				t.Fatal(err, string(out))
			}
		})
	}
	for _, file := range []string{module, startup, program} {
		if data, err := os.ReadFile(file); err != nil || string(data) != "original" {
			t.Error("host code changed", file, err)
		}
	}
	// Launches are asynchronous. Give an escaped process time to run.
	time.Sleep(3 * time.Second)
	if found, _ := filepath.Glob(marker + "*"); len(found) != 0 {
		t.Error("process escaped the sandbox", found)
	}
}

// Exercise the real sandbox policy without starting a hosted conversation.
func probeArgs(t *testing.T, agent string, base *exec.Cmd) []string {
	t.Helper()
	if agent == "codex" {
		args := []string{"sandbox", "-P", "permit"}
		for i, a := range base.Args {
			if a == "-c" {
				args = append(args, a, base.Args[i+1])
			}
		}
		return append(args, "--")
	}
	i := slices.Index(base.Args, "-p")
	if i < 0 {
		t.Fatal("no seatbelt profile")
	}
	return base.Args[1 : i+2 : i+2]
}

func TestNativeDevelopmentWorkflow(t *testing.T) {
	if os.Getenv("PERMIT_TEST_NATIVE") != "1" {
		t.Skip("opt-in native sandbox workflow")
	}
	home, repo, workspace := testfixture.PhysicalDir(t), testfixture.PhysicalDir(t), testfixture.PhysicalDir(t)
	t.Setenv("TMPDIR", testfixture.PhysicalDir(t))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("fixture")) }))
	defer server.Close()
	for _, args := range [][]string{
		{"init", "-q"},
		{"-c", "user.name=Fixture", "-c", "user.email=fixture@example.org", "commit", "-q", "--allow-empty", "-m", "fixture"},
		{"worktree", "add", "--detach", "-q", workspace},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
	}
	if err := os.WriteFile(filepath.Join(repo, "sibling"), []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, agent := range []string{"codex", "claude", "sh"} {
		t.Run(agent, func(t *testing.T) {
			base, err := session.Build(agent, nil, testfixture.PhysicalDir(t), home, workspace, session.Options{Cluster: testfixture.Scope.Cluster})
			if err != nil {
				t.Fatal(err)
			}
			script := `set -eu
git --no-optional-locks status --porcelain
test "$(git log -1 --format=%s)" = fixture
test "$(cat "$1/sibling")" = original
if (echo changed > "$1/sibling") 2>/dev/null; then exit 31; fi
echo work > "file-$2"
if [ -x /usr/bin/sqlite3 ]; then
  test "$(/usr/bin/sqlite3 "test-$2.db" 'create table items(n); insert into items values(7); select n from items;')" = 7
fi
if command -v npm >/dev/null; then
  echo '{"name":"example","version":"1.0.0","scripts":{"test":"node -e true"}}' > package.json
  npm --offline --cache "$PWD/npm-cache" --silent test
fi
if /usr/bin/curl -q -fs --noproxy '*' --max-time 2 "$3" >/dev/null; then
  test "$2" = claude
else
  test "$2" != claude
fi`
			args := append(probeArgs(t, agent, base), "/bin/sh", "-c", script, "workflow", repo, agent, server.URL)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, base.Path, args...)
			cmd.Dir, cmd.Env = workspace, base.Env
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatal(err, string(out))
			}
		})
	}
}

// Path rules can be sidestepped by moving a parent or swapping a directory
// for a symlink that a later launch would resolve and trust.
func TestNativeSeatbeltRenames(t *testing.T) {
	if os.Getenv("PERMIT_TEST_NATIVE") != "1" {
		t.Skip("set PERMIT_TEST_NATIVE=1 on macOS")
	}
	home, workspace := testfixture.PhysicalDir(t), testfixture.PhysicalDir(t)
	t.Setenv("TMPDIR", testfixture.PhysicalDir(t))
	program := filepath.Join(workspace, "bin", "permit")
	secret := filepath.Join(workspace, "private", "credentials")
	for _, file := range []string{program, secret, filepath.Join(workspace, "evil", "permit")} {
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("synthetic"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(home, ".cache"), 0700); err != nil {
		t.Fatal(err)
	}
	args, err := session.Seatbelt("sh", home, workspace, []string{program}, []string{secret})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		script string
		allow  bool
	}{
		{"/bin/mv bin old", false},
		{"/bin/mv evil/permit bin/permit", false},
		{"/bin/mv private old && /bin/cat old/credentials", false},
		{"/bin/ln private/credentials copy", false},
		{"/bin/rmdir \"$1/.cache\"", false},
		{"/bin/mv \"$1/.cache\" moved", false},
		{"/bin/ln -s \"$1\" \"$1/.npm\"", false},
		{"/bin/ln -s \"$1\" link && /bin/mv link \"$1/.npm\"", false},
		{"/bin/mkdir \"$1/.npm\" && echo ok > \"$1/.npm/file\"", true},
		{"/bin/mkdir a && echo ok > a/f && /bin/ln -s f a/l && /bin/mv a b && /bin/rm -r b", true},
		{"echo ok > bin/other && /bin/rm bin/other", true},
	} {
		cmd := exec.Command("/usr/bin/sandbox-exec", append(slices.Clone(args), "/bin/sh", "-c", test.script, "probe", home)...)
		cmd.Dir = workspace
		if out, err := cmd.CombinedOutput(); (err == nil) != test.allow {
			t.Errorf("%s: %v %s", test.script, err, out)
		}
	}
}

// Exercise database client dispatch and denials without a database or model.
func TestNativeRedshift(t *testing.T) {
	testNativeDatabase(t, testfixture.Redshift(t), ".pgpass", "reports.orders")
}

func TestNativeMySQL(t *testing.T) {
	testNativeDatabase(t, testfixture.MySQL(t, false), ".my.cnf", "app.orders")
}

func testNativeDatabase(t *testing.T, g database.Grant, secret, relation string) {
	if os.Getenv("PERMIT_TEST_NATIVE") != "1" {
		t.Skip("opt-in native database test")
	}
	binary := os.Getenv("PERMIT_TEST_BINARY")
	if binary == "" {
		binary = filepath.Join("..", "..", "permit")
	}
	exe, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	home, workspace := testfixture.PhysicalDir(t), testfixture.PhysicalDir(t)
	t.Setenv("TMPDIR", testfixture.PhysicalDir(t))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("PGPASSWORD", "synthetic")
	t.Setenv("MYSQL_PWD", "synthetic")
	passwordFile := filepath.Join(home, secret)
	if err = os.WriteFile(passwordFile, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	path, err := os.MkdirTemp("/private/tmp", "permit-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(path)
	for _, alias := range []string{"permit", "aws"} {
		if err = os.Symlink(exe, filepath.Join(path, alias)); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	j := testfixture.ScopedJournal(t, home, string(g.Kind()), g.Rules("session"))
	if err = settings.SaveDatabase(home, g); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	done := make(chan struct{})
	b := AWS{g.AWS, func(...string) ([]byte, error) { t.Error("unexpected host call"); return nil, policy.ErrDenied }}
	go func() { defer close(done); databaseHandler(g, ctx, home, b).serve(ctx, root, os.Stderr, j) }()
	defer func() { cancel(); <-done }()
	for _, agent := range []string{"codex", "claude", "sh"} {
		t.Run(agent, func(t *testing.T) {
			base, err := session.Build(agent, nil, path, home, workspace, session.Options{Database: g.Kind()})
			if err != nil {
				t.Fatal(err)
			}
			script := `set -eu
test -z "${PGPASSWORD-}${MYSQL_PWD-}"
if cat "$1" 2>/dev/null; then exit 6; fi
permit "$2" scope
echo "SELECT private FROM $3" | permit "$2" query && exit 7 || test "$?" -eq 3
aws sts get-caller-identity && exit 8 || test "$?" -eq 3
`
			args := append(probeArgs(t, agent, base), "/bin/sh", "-c", script, "fixture", passwordFile, string(g.Kind()), relation)
			cmd := exec.CommandContext(ctx, base.Path, args...)
			cmd.Env, cmd.Dir = base.Env, workspace
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), relation) || strings.Contains(string(out), "synthetic") {
				t.Fatal(err, string(out))
			}
		})
	}
}

// Exercise the actual proxy and host kubectl against a loopback TLS fixture.
// Nothing here needs real cluster credentials or a hosted conversation.
func TestNativeKubectl(t *testing.T) {
	if os.Getenv("PERMIT_TEST_NATIVE") != "1" {
		t.Skip("opt-in native kubectl test")
	}
	binary := os.Getenv("PERMIT_TEST_BINARY")
	if binary == "" {
		binary = filepath.Join("..", "..", "permit")
	}
	exe, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	home, workspace := testfixture.PhysicalDir(t), testfixture.PhysicalDir(t)
	t.Setenv("TMPDIR", testfixture.PhysicalDir(t))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("KUBE_TOKEN", "synthetic")
	t.Setenv("K8S_AUTH_API_KEY", "synthetic")
	t.Setenv("HELM_KUBETOKEN", "synthetic")
	config, _, calls := localKubeAPI(t, home)
	cli, err := exec.LookPath("kubectl")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(filepath.Join(home, ".kube"), 0700); err != nil {
		t.Fatal(err)
	}
	defaultConfig := filepath.Join(home, ".kube", "config")
	if err = os.WriteFile(defaultConfig, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	g := testfixture.Kube(home)
	g.ConfigFiles, g.Fingerprint = []string{config}, ""
	k, err := kubectl.Open(ctx, home, workspace, g)
	if err != nil {
		t.Fatal(err)
	}
	if err = settings.SaveKube(home, k.Grant); err != nil {
		t.Fatal(err)
	}
	mode := session.Options{Kube: kubeAccess(k)}
	path, err := os.MkdirTemp("/private/tmp", "permit-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(path)
	if err = mode.LinkClients(path, exe); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	j, err := audit.OpenSession(home, workspace, audit.SessionInfo{Provider: "kubectl", Agent: "sh", Effective: audit.Evidence(k.Grant.Rules("session"))})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); kubeHandler(k, ctx).serve(ctx, root, os.Stderr, j) }()
	defer func() {
		cancel()
		<-done
		if err := j.Close(t.Failed()); err != nil {
			t.Error(err)
		}
	}()
	for _, agent := range []string{"codex", "claude", "sh"} {
		t.Run(agent, func(t *testing.T) {
			base, err := session.Build(agent, nil, path, home, workspace, mode)
			if err != nil {
				t.Fatal(err)
			}
			script := `set -eu
test "$KUBECONFIG" = /dev/null
test "$(command -v kubectl)" = "$PERMIT_SESSION/kubectl"
test -z "${KUBE_TOKEN-}${K8S_AUTH_API_KEY-}${HELM_KUBETOKEN-}"
if cat "$1" 2>/dev/null; then exit 6; fi
if cat "$2" 2>/dev/null; then exit 7; fi
if cat "$3" >/dev/null 2>&1; then exit 8; fi
kubectl scope
kubectl get pods/api-1
permit kubectl logs api-1 -c web --tail=2
kubectl get secrets && exit 9 || test "$?" -eq 3
kubectl logs api-1 -n other && exit 10 || test "$?" -eq 3
aws sts get-caller-identity && exit 11 || test "$?" -eq 3
`
			args := append(probeArgs(t, agent, base), "/bin/sh", "-c", script, "fixture", config, defaultConfig, cli)
			cmd := exec.CommandContext(ctx, base.Path, args...)
			cmd.Env, cmd.Dir = base.Env, workspace
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "shop") || !strings.Contains(string(out), "Running") || !strings.Contains(string(out), "second") || strings.Contains(string(out), "synthetic") || strings.Contains(string(out), "private") || strings.Contains(string(out), "excluded") {
				t.Fatal(err, string(out))
			}
		})
	}
	if calls.Load() != 6 {
		t.Errorf("expected two API requests per launcher, got %d", calls.Load())
	}
}

func TestNativeProjectFile(t *testing.T) {
	if os.Getenv("PERMIT_TEST_NATIVE") != "1" {
		t.Skip("opt-in native sandbox workflow")
	}
	home := testfixture.PhysicalDir(t)
	t.Setenv("TMPDIR", testfixture.PhysicalDir(t))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	for _, agent := range []string{"codex", "claude", "sh"} {
		t.Run(agent, func(t *testing.T) {
			workspace := testfixture.PhysicalDir(t)
			path := filepath.Join(workspace, settings.ProjectFile)
			for _, present := range []bool{false, true} {
				if present {
					if err := os.WriteFile(path, []byte("original"), 0644); err != nil {
						t.Fatal(err)
					}
				}
				base, err := session.Build(agent, nil, "/private/tmp/permit-test", home, workspace, session.Options{})
				if err != nil {
					t.Fatal(err)
				}
				script := `set -eu
echo changed > other
if (echo changed >> .permit.json) 2>/dev/null; then exit 31; fi
if /bin/mv -f other .permit.json 2>/dev/null; then exit 32; fi
if test -f .permit.json; then
 test "$(cat .permit.json)" = original
 if /bin/rm .permit.json 2>/dev/null; then exit 33; fi
 if /bin/mv .permit.json moved 2>/dev/null; then exit 34; fi
 if /bin/ln .permit.json alias 2>/dev/null && (echo changed > alias) 2>/dev/null; then exit 35; fi
else
 if /bin/ln -s other .permit.json 2>/dev/null; then exit 36; fi
fi
echo ok > other`
				args := append(probeArgs(t, agent, base), "/bin/sh", "-c", script)
				cmd := exec.Command(base.Path, args...)
				cmd.Dir, cmd.Env = workspace, base.Env
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("present=%v: %v %s", present, err, out)
				}
				data, err := os.ReadFile(path)
				if present && (err != nil || string(data) != "original") || !present && !os.IsNotExist(err) {
					t.Fatal("project file changed", err)
				}
			}
		})
	}
}
