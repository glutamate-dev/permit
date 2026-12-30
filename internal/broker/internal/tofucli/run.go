package tofucli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/glutamate-dev/permit/internal/tofu"
)

// Credentials are short-lived. They reach OpenTofu through its environment,
// which configuration cannot read.
type Credentials struct {
	AccessKeyID, SecretAccessKey, SessionToken string
	Region                                     string
}

const (
	// maxJSON bounds the plan, which repeats the state.
	maxJSON = 128 << 20
	maxText = 1 << 20
)

// Failure is a run that OpenTofu ended with an error.
type Failure struct {
	Step   string
	Errors tofu.Errors
	// Other is what OpenTofu said outside its error format. Only the person
	// may read it.
	Other string
	// Refused is set when the run asked for a host other than AWS.
	Refused bool
}

func (f *Failure) Error() string { return "OpenTofu " + f.Step + " failed" }

// Prepare installs the approved providers without network or login. Only then
// does it open the approved state.
func (w *Workspace) Prepare(ctx context.Context, c Credentials) error {
	args := []string{"init", "-json", "-input=false", "-get=false", "-lockfile=readonly"}
	if !w.locked {
		// A read-only lock file has to exist.
		if err := os.WriteFile(w.dir+"/"+LockFile, nil, 0600); err != nil {
			return err
		}
	}
	if _, err := w.tofu(ctx, install, nil, append(args, "-backend=false")...); err != nil {
		return err
	}
	_, err := w.tofu(ctx, run, &c, args...)
	return err
}

// Plan saves a plan in the workspace and returns its JSON form. Both can hold
// secrets in the clear. Only a plan that will be applied needs the state lock,
// which a read-only role could not take.
func (w *Workspace) Plan(ctx context.Context, c Credentials, lock bool, variables ...string) ([]byte, error) {
	args := []string{"plan", "-json", "-input=false", "-out=" + w.path("home/plan"), "-lock=" + strconv.FormatBool(lock), "-lock-timeout=30s"}
	for _, file := range variables {
		if !filepath.IsLocal(file) {
			return nil, errors.New("files with variables must be inside the OpenTofu directory")
		}
		args = append(args, "-var-file="+file)
	}
	if _, err := w.tofu(ctx, run, &c, args...); err != nil {
		return nil, err
	}
	return w.tofu(ctx, run, nil, "show", "-json", w.path("home/plan"))
}

// Apply runs the plan that the last call of Plan saved.
func (w *Workspace) Apply(ctx context.Context, c Credentials) error {
	_, err := w.tofu(ctx, run, &c, "apply", "-json", "-input=false", "-lock-timeout=30s", w.path("home/plan"))
	return err
}

func (w *Workspace) tofu(ctx context.Context, p phase, c *Credentials, args ...string) ([]byte, error) {
	// The profile allows the program in bin only, and it is there only until
	// OpenTofu has started. Moving one copy spares macOS a new check each time.
	if err := os.Rename(w.path("held/tofu"), w.path("bin/tofu")); err != nil {
		return nil, err
	}
	defer os.Rename(w.path("bin/tofu"), w.path("held/tofu"))
	port := 0
	var px *proxy
	if c != nil {
		var err error
		dial := w.dial
		if dial == nil {
			dial = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
		}
		if px, err = startProxy(dial); err != nil {
			return nil, err
		}
		defer px.close()
		port = px.port
	}
	settings := w.path("t/settings")
	os.Remove(settings)
	if err := unix.Mkfifo(settings, 0600); err != nil {
		return nil, err
	}
	defer os.Remove(settings)

	cmd := exec.CommandContext(ctx, "/usr/bin/sandbox-exec", append(append(w.confinement(p, port), w.path("bin/tofu")), args...)...)
	cmd.Dir = w.dir
	cmd.Env = w.environment(c, port)
	// The terminal must not interrupt OpenTofu a second time. It would then
	// stop without saving the state.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = time.Minute
	if args[0] == "apply" {
		// Ending it by force would lose the record of what it created.
		cmd.WaitDelay = 30 * time.Minute
	}
	out, diagnostic := limited{max: maxJSON}, limited{max: maxText}
	cmd.Stdout, cmd.Stderr = &out, &diagnostic
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	var exit error
	ended := make(chan struct{})
	go func() { exit = cmd.Wait(); close(ended) }()
	err := w.release(settings, ended)
	if err != nil {
		// It waits for settings that will not come, or has already ended.
		cmd.Process.Kill()
	}
	<-ended
	if err != nil && exit == nil {
		return nil, err
	}
	if exit != nil {
		return nil, &Failure{Step: args[0], Errors: tofu.Diagnostics(out.Bytes()), Other: diagnostic.String(), Refused: px != nil && px.Refused()}
	}
	if out.over {
		return nil, fmt.Errorf("the plan is larger than %d MB", maxJSON>>20)
	}
	return out.Bytes(), nil
}

// release lets a started OpenTofu read its settings, once its program file is
// out of reach. A provider can be told to start programs, and must not find one
// that would apply something else with the same login.
func (w *Workspace) release(settings string, ended <-chan struct{}) error {
	wait := func() error {
		select {
		case <-ended:
			return errors.New("OpenTofu ended early")
		case <-time.After(2 * time.Millisecond):
			return nil
		}
	}
	in := -1
	for in < 0 {
		// Opening succeeds only when OpenTofu waits at the other end.
		var err error
		if in, err = unix.Open(settings, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0); err == nil {
			break
		}
		if !errors.Is(err, unix.ENXIO) {
			return err
		}
		if err := wait(); err != nil {
			return err
		}
	}
	if err := w.pass(settings, in, wait); err != nil {
		return err
	}
	// macOS sometimes does not wake a reader at the end of a pipe, and OpenTofu
	// would wait forever. Ending it again wakes it. Without a reader, opening
	// the pipe fails and the work is done.
	for {
		again, err := unix.Open(settings, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENXIO) {
			return nil
		} else if err != nil {
			return err
		}
		unix.Close(again)
		if wait() != nil {
			return nil // it has read everything and finished already
		}
	}
}

// pass writes the settings and returns when OpenTofu has read them.
func (w *Workspace) pass(settings string, in int, wait func() error) error {
	defer unix.Close(in)
	// OpenTofu opens the file once to see that it exists and again to read it.
	// Holding both ends keeps the text in the pipe until the second time.
	out, err := unix.Open(settings, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(out)
	if err := os.Rename(w.path("bin/tofu"), w.path("held/tofu")); err != nil {
		return err
	}
	text := "disable_checkpoint = true\nprovider_installation {\n  filesystem_mirror {\n    path = " + strconv.Quote(w.path("plugins")) + "\n  }\n}\n"
	if n, err := unix.Write(in, []byte(text)); err != nil || n != len(text) {
		return errors.New("cannot pass the settings to OpenTofu")
	}
	for {
		if n, err := unread(out); err != nil || n == 0 {
			return err
		}
		if err := wait(); err != nil {
			return err
		}
	}
}

func (w *Workspace) environment(c *Credentials, port int) []string {
	env := []string{
		"HOME=" + w.path("home"), "TMPDIR=" + w.path("t"), "PLUGIN_UNIX_SOCKET_DIR=" + w.path("t"), "PATH=",
		"TF_CLI_CONFIG_FILE=" + w.path("t/settings"), "TF_IN_AUTOMATION=1", "TF_INPUT=0", "CHECKPOINT_DISABLE=1",
		"AWS_EC2_METADATA_DISABLED=true", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true", "AWS_SDK_UA_APP_ID=permit", "LC_ALL=en_US.UTF-8",
	}
	if w.name != "" && w.name != "default" {
		env = append(env, "TF_WORKSPACE="+w.name)
	}
	if w.Tag != "" {
		env = append(env, "TF_APPEND_USER_AGENT="+w.Tag)
	}
	if c != nil {
		env = append(env, "HTTPS_PROXY=http://127.0.0.1:"+strconv.Itoa(port), "HTTP_PROXY=http://127.0.0.1:"+strconv.Itoa(port),
			"AWS_ACCESS_KEY_ID="+c.AccessKeyID, "AWS_SECRET_ACCESS_KEY="+c.SecretAccessKey, "AWS_REGION="+c.Region, "AWS_DEFAULT_REGION="+c.Region)
		if c.SessionToken != "" {
			env = append(env, "AWS_SESSION_TOKEN="+c.SessionToken)
		}
	}
	return append(env, w.extra...)
}

// limited keeps the start of the output and lets the program finish. Ending an
// apply because it talks too much would leave the state unsaved.
type limited struct {
	bytes.Buffer
	max  int
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	if keep := l.max - l.Len(); len(p) > keep {
		l.over = true
		l.Buffer.Write(p[:keep])
		return len(p), nil
	}
	return l.Buffer.Write(p)
}
