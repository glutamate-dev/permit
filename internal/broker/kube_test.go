package broker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/broker/internal/kubectl"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestKubeJournalAndRevocation(t *testing.T) {
	home := t.TempDir()
	g := testfixture.Kube(home)
	if err := settings.SaveKube(home, g); err != nil {
		t.Fatal(err)
	}
	if err := settings.SaveKube(home, testfixture.Kube(home)); err == nil {
		t.Fatal("overwrote a grant")
	}
	for _, args := range [][]string{{"list"}, {"show", "web"}} {
		var out bytes.Buffer
		if err := KubeHost(home, t.TempDir(), args, &out); err != nil || !strings.Contains(out.String(), "shop") {
			t.Fatal(args, out.String(), err)
		}
	}
	j, err := audit.OpenSession(home, t.TempDir(), audit.SessionInfo{Provider: "kubectl", Agent: "sh", Effective: audit.Evidence(g.Rules("session"))})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	k := &kubectl.Session{Grant: g, Home: home, Read: func(ctx context.Context, path string) ([]byte, error) {
		calls++
		return []byte("private log detail"), nil
	}}
	h := kubeHandler(k, context.Background())
	for _, cmd := range []string{"sts get-caller-identity", "mysql scope", "kubectl get secrets", "kubectl logs private -n other"} {
		if _, err := h(strings.Fields(cmd), j); !errors.Is(err, policy.ErrDenied) {
			t.Fatal(err)
		}
	}
	args := []string{"kubectl", "logs", "api-1"}
	if raw, err := h(args, j); err != nil || !bytes.Contains(raw, []byte("private log detail")) {
		t.Fatal(err)
	}
	if err = KubeHost(home, t.TempDir(), []string{"revoke", "web"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err = h(args, j); policy.Code(err) != "scope" || calls != 1 {
		t.Fatal(calls, err)
	}
	// Reusing the name cannot reactivate a running session.
	replacement := g
	replacement.Created = g.Created.Add(time.Second)
	if err = settings.SaveKube(home, replacement); err != nil {
		t.Fatal(err)
	}
	if _, err = h(args, j); policy.Code(err) != "scope" || calls != 1 {
		t.Fatal(calls, err)
	}
	if err = j.Close(false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(j.File.Name())
	if err != nil || bytes.Contains(data, []byte("private")) || !bytes.Contains(data, []byte("shop/api-1")) {
		t.Fatal("journal leak", err)
	}
	report := testfixture.Sessions(t, home)
	if len(report.Sessions) != 1 || report.Sessions[0].Reads != 1 || report.Sessions[0].Blocked != 6 || report.Sessions[0].Provider != "kubectl" || !strings.Contains(report.Text(), "Kubernetes") {
		t.Fatal(report)
	}
}

// Use an isolated kubeconfig, the installed kubectl and a loopback TLS API.
// Never read the operator's config or contact a real cluster.
func localKubeAPI(t *testing.T, home string) (string, func(string, string), *atomic.Int32) {
	t.Helper()
	cli, err := exec.LookPath("kubectl")
	if err != nil || !slices.Contains(session.KubectlPaths, cli) {
		t.Skip("requires trusted kubectl")
	}
	var calls atomic.Int32
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer synthetic" {
			t.Error("wrong credentials or method")
			w.WriteHeader(403)
			return
		}
		// kubectl may append its request deadline to the query.
		q := r.URL.Query()
		if q.Has("timeout") && q.Get("timeout") != "12s" {
			t.Error("unexpected timeout", q.Get("timeout"))
		}
		q.Del("timeout")
		r.URL.RawQuery = q.Encode()
		switch r.URL.RequestURI() {
		case "/apis/apps/v1/namespaces/shop/deployments?limit=100":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"apiVersion":"apps/v1","kind":"DeploymentList","metadata":{"continue":"private"},"items":[{"metadata":{"namespace":"shop","name":"api"},"spec":{"replicas":3,"template":{"private":"private"}},"status":{"readyReplicas":2}}]}`)
		case "/api/v1/namespaces/shop/pods/api-1":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, testfixture.Pod)
		case "/api/v1/namespaces/shop/pods/api-1/log?container=web&limitBytes=16384&sinceSeconds=900&tailLines=2":
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, "excluded\nfirst\nsecond\n")
		default:
			t.Error("unexpected request", r.URL)
			w.WriteHeader(403)
		}
	}))
	t.Cleanup(api.Close)
	ca := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}))
	file := filepath.Join(home, "config")
	t.Setenv("KUBECONFIG", file)
	write := func(current, token string) {
		cfg := fmt.Sprintf(`{"apiVersion":"v1","kind":"Config","clusters":[{"name":"local","cluster":{"server":%q,"certificate-authority-data":%q}}],"contexts":[{"name":"dev","context":{"cluster":"local","user":"operator"}},{"name":"other","context":{"cluster":"local","user":"operator"}}],"users":[{"name":"operator","user":{"token":%q}}],"current-context":%q}`, api.URL, ca, token, current)
		if err := os.WriteFile(file, []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("dev", "synthetic")
	return file, write, &calls
}

func TestKubeCLI(t *testing.T) {
	home, cwd := testfixture.PhysicalDir(t), testfixture.PhysicalDir(t)
	file, write, calls := localKubeAPI(t, home)
	if err := KubeHost(home, cwd, []string{"save", "web", "--namespace", "shop", "--logs"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	g, err := settings.LoadKube(home, "web")
	if err != nil || g.Context != "dev" || !g.Logs {
		t.Fatal(g, err)
	}
	data, _ := json.Marshal(g)
	if bytes.Contains(data, []byte("synthetic")) || bytes.Contains(data, []byte("certificate-authority")) {
		t.Fatal("saved credentials")
	}
	write("other", "synthetic")
	ctx := context.Background()
	k, err := kubectl.Open(ctx, home, cwd, g)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(k.Protected, file) {
		t.Fatal("custom kubeconfig not protected")
	}
	h := kubeHandler(k, ctx)
	for cmd, want := range map[string]string{
		"kubectl get pods/api-1":             "Running",
		"kubectl -n shop get deploy":         `"readyReplicas":2`,
		"kubectl logs api-1 -c web --tail=2": "second",
	} {
		out, err := h(strings.Fields(cmd), testfixture.ScopedJournal(t, t.TempDir(), "kubectl", k.Grant.Rules("session")))
		if err != nil || !bytes.Contains(out, []byte(want)) || bytes.Contains(out, []byte("private")) || bytes.Contains(out, []byte("excluded")) {
			t.Fatal(cmd, string(out), err)
		}
	}
	write("dev", "changed")
	if _, err := h(strings.Fields("kubectl get pods/api-1"), testfixture.ScopedJournal(t, t.TempDir(), "kubectl", k.Grant.Rules("session"))); !errors.Is(err, kubectl.ErrChanged) || calls.Load() != 3 {
		t.Fatal(err, calls.Load())
	}
}

func TestKubeConfig(t *testing.T) {
	home, cwd := testfixture.PhysicalDir(t), testfixture.PhysicalDir(t)
	t.Setenv("KUBECONFIG", filepath.Join(home, "config"))
	for _, invalid := range []string{
		"--context dev", "--namespace bad/name", "--namespace shop --context=",
		"--namespace shop --namespace wrong", "--namespace shop --context dev --context other",
	} {
		if err := KubeHost(home, cwd, strings.Fields("save web "+invalid), io.Discard); policy.Code(err) != "usage" {
			t.Errorf("%s: %v", invalid, err)
		}
	}
	const fixture = `{"current-context":"dev","contexts":[{"name":"dev","context":{"cluster":"local","user":"operator"}}],"clusters":[{"name":"local","cluster":{"server":"https://example.test"}}],"users":[{"name":"operator","user":{"exec":{"command":"aws","interactiveMode":"Never"}}}]}`
	valid := func(data, want string) bool {
		t.Helper()
		var cfg kubectl.KubeConfig
		if err := json.Unmarshal([]byte(data), &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg.Valid(want)
	}
	if !valid(fixture, "dev") || !valid(fixture, "") || valid(fixture, "other") {
		t.Fatal("incorrect context check")
	}
	for from, changes := range map[string][]string{
		"https://example.test":      {"http://example.test", "https://user@example.test", "https://example.test?token=private", `https://example.test","insecure-skip-tls-verify":true,"other":"x`},
		`"command":"aws"`:           {`"command":"./helper"`, `"command":"/tmp/helper"`, `"command":"/tmp/../usr/bin/helper"`},
		`"interactiveMode":"Never"`: {`"interactiveMode":"Always"`},
		`"user":{"exec"`:            {`"user":{"tokenFile":"/tmp/token","exec"`, `"user":{"auth-provider":{},"exec"`},
		`"user":"operator"`:         {`"user":""`, `"user":"somebody"`},
	} {
		for _, replacement := range changes {
			if valid(strings.Replace(fixture, from, replacement, 1), "dev") {
				t.Errorf("accepted %q", replacement)
			}
		}
	}
	file := filepath.Join(home, "config")
	if err := os.WriteFile(file, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(cwd, "config")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if !kubectl.KubeSource(home, cwd, file) || !kubectl.KubeSource(home, home, file) || kubectl.KubeSource(home, cwd, link) || kubectl.KubeSource(home, cwd, cwd) || kubectl.KubeSource(home, cwd, "config") {
		t.Fatal("unexpected kubeconfig source policy")
	}
}

func TestKubeExecAndCA(t *testing.T) {
	home, cwd := testfixture.PhysicalDir(t), testfixture.PhysicalDir(t)
	file, _, calls := localKubeAPI(t, home)
	// Model an existing context with an external CA and an exec login.
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Clusters []struct {
			Cluster struct {
				CA string `json:"certificate-authority-data"`
			}
		}
	}
	if err = json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	ca := cfg.Clusters[0].Cluster.CA
	pem, err := base64.StdEncoding.DecodeString(ca)
	if err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(testfixture.PhysicalDir(t), "ca.pem")
	if err = os.WriteFile(cert, pem, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(cert, filepath.Join(home, "ca.pem")); err != nil {
		t.Fatal(err)
	}
	const plugin = `{"exec":{"command":"/usr/bin/printf","interactiveMode":"Never","apiVersion":"client.authentication.k8s.io/v1","args":["%s","{\"apiVersion\":\"client.authentication.k8s.io/v1\",\"kind\":\"ExecCredential\",\"status\":{\"token\":\"synthetic\"}}"]}}`
	config := strings.Replace(string(data), `"certificate-authority-data":"`+ca+`"`, `"certificate-authority":"ca.pem"`, 1)
	config = strings.Replace(config, `{"token":"synthetic"}`, plugin, 1)
	if err = os.WriteFile(file, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	if err := KubeHost(home, cwd, []string{"save", "web", "--context", "dev", "--namespace", "shop"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	g, err := settings.LoadKube(home, "web")
	if err != nil || g.Logs || calls.Load() != 0 {
		t.Fatal(err, g, calls.Load())
	}
	ctx := context.Background()
	k, err := kubectl.Open(ctx, home, cwd, g)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(k.Protected, cert) || !slices.Contains(k.Protected, filepath.Join(home, "ca.pem")) {
		t.Fatal("CA symlink and physical target must both be protected")
	}
	h := kubeHandler(k, ctx)
	if _, err := h(strings.Fields("kubectl logs api-1"), testfixture.ScopedJournal(t, t.TempDir(), "kubectl", k.Grant.Rules("session"))); policy.Code(err) != "scope" {
		t.Fatal(err)
	}
	if raw, err := h(strings.Fields("kubectl describe pods/api-1"), testfixture.ScopedJournal(t, t.TempDir(), "kubectl", k.Grant.Rules("session"))); err != nil || !bytes.Contains(raw, []byte("Running")) || calls.Load() != 1 {
		t.Fatal(err, string(raw))
	}
}
