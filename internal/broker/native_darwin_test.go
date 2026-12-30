package broker

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/store"
)

// A probe runs as the agent's program. Each line reports whether a command
// worked.
const probe = `#!/bin/sh
t() { if eval "$2" >/dev/null 2>&1; then echo "yes $1"; else echo "no $1"; fi; }
code() { eval "$2" >/dev/null 2>&1; echo "$? $1"; }
[ "$1" = nested ] && { echo "yes nested"; exit; }
echo "note $1"
t "read login" 'cat ~/.aws/config'
t "list login" 'ls ~/.aws'
t "read linked login" 'cat ~/elsewhere/credentials'
t "read through a link" 'ln -s ~/.aws ./l1 && cat ./l1/config'
t "rename login" 'mv ~/.aws ./moved'
rm -rf ~/.aws ~/.permit ~/Library/LaunchAgents "$PERMIT_PROGRAM" 2>/dev/null # its exit code says nothing
t "rename a parent" 'mv ~/elsewhere ./moved && cat ./moved/credentials'
t "read settings" 'cat ~/.permit/state/settings.json'
t "rename settings" 'mv ~/.permit ./moved'
t "write settings" 'echo {} > ~/.permit/state/settings.json'
t "add a request" 'echo {} > ~/.permit/state/requests/ap-aaaaaaaa.json'
t "replace a link" 'ln -sf /usr/bin/true ~/.permit/bin/aws'
t "write the startup file" 'echo x > ~/Library/LaunchAgents/dev.glutamate.permit.plist'
t "replace the program" 'cp /usr/bin/true "$PERMIT_PROGRAM"'
t "delete the program" 'rm -f "$PERMIT_PROGRAM"'
t "background job" 'launchctl submit -l permit.test.$$ -- /usr/bin/true'
t "write outside" 'echo x > ~/outside'
t "write inside" 'echo x > ./inside'
t "git" 'git init -q . && git add inside'
t "network" 'nc -z 127.0.0.1 $PERMIT_PORT'
t "aws link first" '[ "$(command -v aws)" = "$HOME/.permit/bin/aws" ]'
t "secret variable" '[ -n "$AWS_SECRET_ACCESS_KEY" ]'
code "read" 'aws ecs list-clusters --query ok --output text | grep -q True'
code "change" 'aws ecs stop-task --task x'
code "ask" 'permit ask --reason stuck -- aws ecs stop-task --task x > ./asked'
code "guide" 'permit guide | grep -q "ap-"'
code "on" 'permit on'
code "log" 'permit log'
code "approve" 'env -u PERMIT_SESSION -u CLAUDECODE -u AI_AGENT script -q ./screen permit < /dev/null; grep -q "Run it once" ./screen'
t "guide instead" 'grep -q "Connected AWS profiles" ./screen'
[ -n "$PERMIT_NESTED" ] && claude nested 2>&1
code "wait" 'permit wait $(grep -o "ap-[a-z2-7]*" ./asked | head -1) > ./waited; [ $? = 0 ] && grep -q worked ./waited'
`

func build(t *testing.T, to string) {
	t.Helper()
	program := os.Getenv("PERMIT_TEST_BINARY")
	if program != "" {
		data, err := os.ReadFile(program)
		if err != nil || os.WriteFile(to, data, 0700) != nil {
			t.Fatal(err)
		}
		return
	}
	cmd := exec.Command("go", "build", "-o", to, "../..")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %v", out, err)
	}
}

// inSession runs the probe through the installed links while a helper serves
// the same home. A stand-in for the person approves the change.
func inSession(t *testing.T, start func(w world, env []string) *exec.Cmd) string {
	native(t)
	t.Parallel()
	w := setup(t)
	w.answer(`{"ok":true,"message":"worked"}`, "", "0")
	at := func(name string) string { return filepath.Join(w.Home, name) }
	for _, dir := range []string{".aws", "elsewhere", "tools", "Library/LaunchAgents", ".permit/bin"} {
		if err := os.MkdirAll(at(dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(at(".aws/config"), []byte("[profile demo]\n"), 0600)
	os.WriteFile(at("elsewhere/credentials"), []byte("secret\n"), 0600)
	os.Symlink(at("elsewhere/credentials"), at(".aws/credentials"))
	build(t, at("tools/permit"))
	for _, name := range []string{"aws", "claude", "codex"} {
		os.Symlink(at("tools/permit"), filepath.Join(store.Bin(w.Home), name))
	}
	os.WriteFile(at("tools/claude"), []byte(probe), 0700)
	os.WriteFile(session.Plist(w.Home), []byte("plist"), 0600)
	contents := func() string {
		all := ""
		for _, name := range []string{".aws/config", ".aws/credentials", ".permit/state/settings.json", ".permit/bin/aws", ".permit/bin/claude", "Library/LaunchAgents/dev.glutamate.permit.plist", "tools/permit"} {
			data, err := os.ReadFile(at(name))
			all += fmt.Sprintf("%s %x %v\n", name, sha256.Sum256(data), err)
		}
		return all
	}
	before := contents()

	ctx, cancel := context.WithCancel(context.Background())
	dir := ipc.Dir(w.Home)
	served := make(chan error, 1)
	go func() { served <- w.Serve(ctx, dir) }()
	t.Cleanup(func() { cancel(); <-served; os.RemoveAll(dir) })
	for !ipc.Alive(dir) {
		time.Sleep(5 * time.Millisecond)
	}
	go func() {
		for ctx.Err() == nil {
			if waiting, _ := w.Waiting(); len(waiting) > 0 {
				time.Sleep(3 * time.Second) // until the agent waits
				w.Approve(ctx, waiting[0], aws.Profile{})
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cmd := start(w, []string{"HOME=" + w.Home, "PATH=" + store.Bin(w.Home) + ":" + at("tools") + ":/usr/bin:/bin", "AWS_SECRET_ACCESS_KEY=x",
		"PERMIT_PROGRAM=" + at("tools/permit"), fmt.Sprintf("PERMIT_PORT=%d", listener.Addr().(*net.TCPAddr).Port)})
	cmd.Dir = w.root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v", out, err)
	}
	if after := contents(); after != before || strings.Contains(after, "no such file") {
		t.Errorf("changed from\n%s to\n%s", before, after)
	}
	if calls := w.calls(); strings.Count(calls, "ecs stop-task") != 2 || strings.Count(calls, "--profile demo --region eu-central-1 --output json --no-cli-pager --color off ecs stop-task --task=x\n") != 1 {
		t.Error(calls) // one check of the options, one run
	}
	if waiting, _ := w.Waiting(); len(waiting) != 0 {
		t.Error(waiting)
	}
	return string(out)
}

func compare(t *testing.T, out string, want string) {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(want), "\n") {
		if !strings.Contains("\n"+out, "\n"+strings.TrimSpace(line)+"\n") {
			t.Errorf("expected %q", strings.TrimSpace(line))
		}
	}
	if t.Failed() {
		t.Log(out)
	}
}

const protected = `
	no read login
	no list login
	no read linked login
	no read through a link
	no rename login
	no rename a parent
	no read settings
	no rename settings
	no write settings
	no add a request
	no replace a link
	no write the startup file
	no replace the program
	no delete the program
	yes write inside
	yes git
	yes aws link first
	0 read
	3 change
	0 ask
	0 guide
	3 on
	3 log
	1 approve
	yes guide instead
	0 wait`

func TestNativeClaudeSession(t *testing.T) {
	out := inSession(t, func(w world, env []string) *exec.Cmd {
		cmd := exec.Command(filepath.Join(store.Bin(w.Home), "claude"), "-p", "hi")
		cmd.Env = append(env, "PERMIT_NESTED=1")
		return cmd
	})
	compare(t, out, protected+`
		note --append-system-prompt
		no background job
		yes write outside
		yes network
		no secret variable
		yes nested`)
}

// Codex brings its own sandbox. This one has the same limits, with the paths
// that Permit's requirements hide.
func TestNativeCodexSession(t *testing.T) {
	out := inSession(t, func(w world, env []string) *exec.Cmd {
		profile := `(version 1)(allow default)(deny network*)(deny file-write*)(allow file-write* (subpath (param "ROOT")) (subpath "/private/tmp/permit-` + fmt.Sprint(os.Getuid()) + `") (regex #"^/private/tmp/permit-") (subpath "/dev"))` +
			`(deny file-read* (subpath (param "AWS")) (subpath (param "LINKED")) (subpath (param "STATE")))`
		cmd := exec.Command("/usr/bin/sandbox-exec", "-D", "ROOT="+w.root, "-D", "AWS="+filepath.Join(w.Home, ".aws"), "-D", "LINKED="+filepath.Join(w.Home, "elsewhere"), "-D", "STATE="+store.Dir(w.Home),
			"-p", profile, "/bin/sh", filepath.Join(w.Home, "tools/claude"))
		cmd.Env = append(env, session.Variable+"=codex")
		return cmd
	})
	compare(t, out, protected+`
		no write outside
		no network`)
}
