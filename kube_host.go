package main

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
)

var kubectlPaths = []string{"/opt/homebrew/bin/kubectl", "/usr/local/bin/kubectl"}
var errKubeRead = errors.New("Kubernetes read failed. Check host login, RBAC, network, object name and response size")
var errKubeChanged = errors.New("Kubernetes context changed. Review it and save a new grant")

type kubeConfig struct {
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

func (c kubeConfig) valid(want string) bool {
	if len(c.Contexts) != 1 || len(c.Clusters) != 1 || len(c.Users) != 1 || !kubeContextName.MatchString(c.Current) ||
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
	cmd.Env = append(hostEnv(h.home), "KUBECTL_KUBERC=false")
	if snapshot != nil {
		cmd.Stdin = bytes.NewReader(snapshot)
	} else {
		cmd.Env = append(cmd.Env, "KUBECONFIG="+strings.Join(files, string(os.PathListSeparator)))
	}
	cmd.WaitDelay = time.Second
	var out, diagnostic limitedOutput
	write := slices.Contains(args, "patch")
	if write {
		cmd.Stderr = &diagnostic
	}
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		if write && ctx.Err() == nil && rejectedWrite(err, &out, &diagnostic, false) {
			return nil, errWriteRejected
		}
		return nil, errKubeRead
	}
	return out.buf.Bytes(), nil
}

// First inspect file references so the sandbox can also protect external
// keys. Minify and flatten the selected context for the actual read. Only
// a fingerprint goes on disk, never the raw config or a bearer token.
func (h kubeHostCLI) config(ctx context.Context, g kubeGrant, flatten bool) (kubeConfig, []byte, error) {
	args := []string{"config", "view", "--minify", "-o", "json"}
	if g.Context != "" {
		args = append(args, "--context="+g.Context)
	}
	if flatten {
		args = append(args, "--flatten", "--raw")
	}
	data, err := h.invoke(ctx, g.ConfigFiles, nil, args...)
	var c kubeConfig
	if err != nil || json.Unmarshal(data, &c) != nil || !c.valid(g.Context) {
		return kubeConfig{}, nil, errKubeConfig
	}
	if flatten && (c.Clusters[0].Cluster.CA != "" || c.Users[0].User.Cert != "" || c.Users[0].User.Key != "") {
		return kubeConfig{}, nil, errKubeConfig
	}
	return c, data, nil
}

func (h kubeHostCLI) snapshot(ctx context.Context, g kubeGrant) ([]byte, string, error) {
	_, raw, err := h.config(ctx, g, true)
	if err != nil {
		return nil, "", err
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(raw))
	if g.Fingerprint != "" && g.Fingerprint != sum {
		return nil, "", errKubeChanged
	}
	return raw, sum, nil
}

// A host can save a grant from its home directory. Launches always call
// checkWorkspace first and cannot turn that directory into a workspace.
func kubeSource(home, cwd, path string) bool {
	if !filepath.IsAbs(path) || path != filepath.Clean(path) {
		return false
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil || cwd != home && (contains(cwd, real) || contains(cwd, filepath.Dir(path))) {
		return false
	}
	st, err := os.Stat(real)
	return err == nil && st.Mode().IsRegular() && st.Size() <= maxOutput
}

func kubePaths(home string) ([]string, error) {
	paths := append([]string{filepath.Join(home, ".kube"), filepath.Join(home, ".kube", "config")}, kubectlPaths...)
	// Protect additional active configs even when reusing an older grant.
	for _, path := range filepath.SplitList(os.Getenv("KUBECONFIG")) {
		if path != "" {
			abs, err := filepath.Abs(path)
			if err != nil {
				return nil, errKubeConfig
			}
			paths = append(paths, abs)
		}
	}
	return paths, nil
}

func openKube(ctx context.Context, home, cwd string, g kubeGrant) (*kubeSession, error) {
	exe, err := exec.LookPath("kubectl")
	if err != nil || !slices.Contains(kubectlPaths, exe) {
		return nil, errors.New("Expected a trusted kubectl at /opt/homebrew/bin/kubectl or /usr/local/bin/kubectl")
	}
	h := kubeHostCLI{home, exe}
	paths, err := kubePaths(home)
	if err != nil || len(g.ConfigFiles) == 0 {
		return nil, errKubeConfig
	}
	for _, path := range g.ConfigFiles {
		if !kubeSource(home, cwd, path) || len(filepath.SplitList(path)) != 1 {
			return nil, errKubeConfig
		}
		paths = append(paths, path)
	}
	cfg, _, err := h.config(ctx, g, false)
	if err != nil {
		return nil, err
	}
	g.Context = cfg.Current
	for _, ref := range []string{cfg.Clusters[0].Cluster.CA, cfg.Users[0].User.Key, cfg.Users[0].User.Cert} {
		if ref == "" {
			continue
		}
		if !filepath.IsAbs(ref) {
			if len(g.ConfigFiles) != 1 {
				return nil, errKubeConfig
			}
			ref = filepath.Join(filepath.Dir(g.ConfigFiles[0]), ref)
		}
		if !kubeSource(home, cwd, ref) {
			return nil, errKubeConfig
		}
		paths = append(paths, ref)
	}
	protected, err := resolvePaths(paths)
	if err != nil {
		return nil, errKubeConfig
	}
	_, fingerprint, err := h.snapshot(ctx, g)
	if err != nil {
		return nil, err
	}
	g.Fingerprint = fingerprint
	if !g.valid() {
		return nil, errKubeConfig
	}
	k := &kubeSession{grant: g, home: home, protected: protected}
	k.read = func(ctx context.Context, path string) ([]byte, error) {
		raw, _, err := h.snapshot(ctx, g)
		if err != nil {
			return nil, err
		}
		// Use precisely the verified bytes. No context lookup between
		// validation and execution. All URLs are built by the host parser.
		return h.invoke(ctx, nil, raw, "--kubeconfig=/dev/stdin", "--context="+g.Context, "--request-timeout=12s", "get", "--raw="+path)
	}
	k.patch = func(ctx context.Context, name string, patch []byte) ([]byte, error) {
		raw, _, err := h.snapshot(ctx, g)
		if err != nil && !errors.Is(err, errKubeChanged) {
			return nil, errChangeState
		}
		if err != nil || !k.current() || !kubeName(name) || ctx.Err() != nil {
			return nil, errDrift
		}
		data, err := h.invoke(ctx, nil, raw, "--kubeconfig=/dev/stdin", "--context="+g.Context, "--namespace="+g.Namespace,
			"--request-timeout=12s", "patch", "deployments.v1.apps", name, "--type=json", "--patch="+string(patch), "-o", "json")
		if errors.Is(err, errWriteRejected) {
			return nil, errWriteRejected
		}
		if err != nil {
			return nil, errUnconfirmed
		}
		return data, nil
	}
	return k, nil
}
