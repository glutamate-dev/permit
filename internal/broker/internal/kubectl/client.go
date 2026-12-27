package kubectl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/broker/internal/hostexec"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/kube"
	"github.com/glutamate-dev/permit/internal/session"
)

var ErrRead = errors.New("Kubernetes read failed. Check host login, RBAC, network, object name and response size")

var ErrChanged = errors.New("Kubernetes context changed. Review it and save a new grant")

type KubeConfig struct {
	Current  string `json:"current-context"`
	Contexts []struct {
		Name    string
		Context struct{ Cluster, User string }
	}
	Clusters []struct {
		Name    string
		Cluster struct {
			Server   string
			Insecure bool   `json:"insecure-skip-tls-verify"`
			CA       string `json:"certificate-authority"`
		}
	}
	Users []struct {
		Name string
		User struct {
			Cert         string `json:"client-certificate"`
			Key          string `json:"client-key"`
			TokenFile    string
			AuthProvider *json.RawMessage `json:"auth-provider"`
			Exec         *struct {
				Command         string
				InteractiveMode string
			}
		}
	}
}

func (c KubeConfig) Valid(want string) bool {
	if len(c.Contexts) != 1 || len(c.Clusters) != 1 || len(c.Users) != 1 || !kube.ContextName.MatchString(c.Current) ||
		c.Current != c.Contexts[0].Name || want != "" && want != c.Current {
		return false
	}
	ref, cluster, user := c.Contexts[0].Context, c.Clusters[0].Cluster, c.Users[0].User
	server, err := url.Parse(cluster.Server)
	if err != nil || server.Scheme != "https" || server.Hostname() == "" || server.User != nil || server.RawQuery != "" || server.Fragment != "" || cluster.Insecure ||
		ref.Cluster == "" || ref.Cluster != c.Clusters[0].Name || ref.User == "" || ref.User != c.Users[0].Name ||
		user.TokenFile != "" || user.AuthProvider != nil {
		return false
	}
	if x := user.Exec; x != nil {
		// Never resolve helpers relative to a checkout or kubeconfig.
		if !slices.Contains([]string{"", "IfAvailable", "Never"}, x.InteractiveMode) ||
			x.Command == "" || strings.HasPrefix(x.Command, ".") || filepath.Clean(x.Command) != x.Command {
			return false
		}
		if strings.Contains(x.Command, "/") && !slices.Contains([]string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"}, filepath.Dir(x.Command)) {
			return false
		}
	}
	return true
}

type kubeHostCLI struct{ home, exe string }

func (h kubeHostCLI) invoke(ctx context.Context, files []string, snapshot []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, h.exe, args...)
	cmd.Dir = h.home
	cmd.Env = append(hostexec.Env(h.home), "KUBECTL_KUBERC=false")
	if snapshot != nil {
		cmd.Stdin = bytes.NewReader(snapshot)
	} else {
		cmd.Env = append(cmd.Env, "KUBECONFIG="+strings.Join(files, string(os.PathListSeparator)))
	}
	cmd.WaitDelay = time.Second
	var out, diagnostic bounded.Output
	write := slices.Contains(args, "patch")
	if write {
		cmd.Stderr = &diagnostic
	}
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		if write && ctx.Err() == nil && hostexec.RejectedWrite(err, &out, &diagnostic, false) {
			return nil, changes.ErrWriteRejected
		}
		return nil, ErrRead
	}
	return out.Buffer.Bytes(), nil
}

// First inspect file references so the sandbox can also protect external
// keys. Minify and flatten the selected context for the actual read. Only
// a fingerprint goes on disk, never the raw config or a bearer token.
func (h kubeHostCLI) config(ctx context.Context, g kube.Grant, flatten bool) (KubeConfig, []byte, error) {
	args := []string{"config", "view", "--minify", "-o", "json"}
	if g.Context != "" {
		args = append(args, "--context="+g.Context)
	}
	if flatten {
		args = append(args, "--flatten", "--raw")
	}
	data, err := h.invoke(ctx, g.ConfigFiles, nil, args...)
	var c KubeConfig
	if err != nil || json.Unmarshal(data, &c) != nil || !c.Valid(g.Context) {
		return KubeConfig{}, nil, kube.ErrConfig
	}
	if flatten && (c.Clusters[0].Cluster.CA != "" || c.Users[0].User.Cert != "" || c.Users[0].User.Key != "") {
		return KubeConfig{}, nil, kube.ErrConfig
	}
	return c, data, nil
}

func (h kubeHostCLI) snapshot(ctx context.Context, g kube.Grant) ([]byte, string, error) {
	_, raw, err := h.config(ctx, g, true)
	if err != nil {
		return nil, "", err
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(raw))
	if g.Fingerprint != "" && g.Fingerprint != sum {
		return nil, "", ErrChanged
	}
	return raw, sum, nil
}

// A host can save a grant from its home directory. Launches always call
// checkWorkspace first and cannot turn that directory into a workspace.
func KubeSource(home, cwd, path string) bool {
	if !filepath.IsAbs(path) || path != filepath.Clean(path) {
		return false
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil || cwd != home && (session.Contains(cwd, real) || session.Contains(cwd, filepath.Dir(path))) {
		return false
	}
	st, err := os.Stat(real)
	return err == nil && st.Mode().IsRegular() && st.Size() <= bounded.MaxOutput
}

// DefaultPaths are the kubeconfig locations and programs to protect in
// every session.
func DefaultPaths(home string) ([]string, error) {
	paths, err := session.KubePaths(home)
	if err != nil {
		return nil, kube.ErrConfig
	}
	return session.ResolvePaths(paths)
}

// References returns every file behind a grant, including external keys.
func References(ctx context.Context, home, cwd string, g kube.Grant) ([]string, error) {
	_, _, paths, err := inspect(ctx, home, cwd, g)
	return paths, err
}

func inspect(ctx context.Context, home, cwd string, g kube.Grant) (kubeHostCLI, string, []string, error) {
	fail := func(err error) (kubeHostCLI, string, []string, error) { return kubeHostCLI{}, "", nil, err }
	exe, err := exec.LookPath("kubectl")
	if err != nil || !slices.Contains(session.KubectlPaths, exe) {
		return fail(errors.New("Expected a trusted kubectl at /opt/homebrew/bin/kubectl or /usr/local/bin/kubectl"))
	}
	h := kubeHostCLI{home, exe}
	paths, err := session.KubePaths(home)
	if err != nil || len(g.ConfigFiles) == 0 {
		return fail(kube.ErrConfig)
	}
	for _, path := range g.ConfigFiles {
		if !KubeSource(home, cwd, path) || len(filepath.SplitList(path)) != 1 {
			return fail(kube.ErrConfig)
		}
		paths = append(paths, path)
	}
	cfg, _, err := h.config(ctx, g, false)
	if err != nil {
		return fail(err)
	}
	for _, ref := range []string{cfg.Clusters[0].Cluster.CA, cfg.Users[0].User.Key, cfg.Users[0].User.Cert} {
		if ref == "" {
			continue
		}
		if !filepath.IsAbs(ref) {
			if len(g.ConfigFiles) != 1 {
				return fail(kube.ErrConfig)
			}
			ref = filepath.Join(filepath.Dir(g.ConfigFiles[0]), ref)
		}
		if !KubeSource(home, cwd, ref) {
			return fail(kube.ErrConfig)
		}
		paths = append(paths, ref)
	}
	protected, err := session.ResolvePaths(paths)
	if err != nil {
		return fail(kube.ErrConfig)
	}
	return h, cfg.Current, protected, nil
}

func Open(ctx context.Context, home, cwd string, g kube.Grant) (*Session, error) {
	h, current, protected, err := inspect(ctx, home, cwd, g)
	if err != nil {
		return nil, err
	}
	g.Context = current
	_, fingerprint, err := h.snapshot(ctx, g)
	if err != nil {
		return nil, err
	}
	g.Fingerprint = fingerprint
	if !g.Valid() {
		return nil, kube.ErrConfig
	}
	k := &Session{Grant: g, Home: home, Protected: protected}
	k.Read = func(ctx context.Context, path string) ([]byte, error) {
		raw, _, err := h.snapshot(ctx, g)
		if err != nil {
			return nil, err
		}
		// Use precisely the verified bytes. No context lookup between
		// validation and execution. All URLs are built by the host parser.
		return h.invoke(ctx, nil, raw, "--kubeconfig=/dev/stdin", "--context="+g.Context, "--request-timeout=12s", "get", "--raw="+path)
	}
	k.Patch = func(ctx context.Context, name string, patch []byte) ([]byte, error) {
		raw, _, err := h.snapshot(ctx, g)
		if err != nil && !errors.Is(err, ErrChanged) {
			return nil, changes.ErrChangeState
		}
		if err != nil || !k.Current() || !kube.ValidName(name) || ctx.Err() != nil {
			return nil, changes.ErrDrift
		}
		data, err := h.invoke(ctx, nil, raw, "--kubeconfig=/dev/stdin", "--context="+g.Context, "--namespace="+g.Namespace,
			"--request-timeout=12s", "patch", "deployments.v1.apps", name, "--type=json", "--patch="+string(patch), "-o", "json")
		if errors.Is(err, changes.ErrWriteRejected) {
			return nil, changes.ErrWriteRejected
		}
		if err != nil {
			return nil, changes.ErrUnconfirmed
		}
		return data, nil
	}
	return k, nil
}
