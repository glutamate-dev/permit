package main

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
)

func sampleKube(home string) kubeGrant {
	return kubeGrant{Name: "web", Created: time.Now().UTC(), Context: "dev", Namespace: "shop", Logs: true, ConfigFiles: []string{filepath.Join(home, ".kube", "config")}, Fingerprint: strings.Repeat("a", 64)}
}

const podFixture = `{"kind":"Pod","apiVersion":"v1","metadata":{"name":"api-1","namespace":"shop","annotations":{"debug":"private"}},"spec":{"containers":[{"name":"web","image":"private","env":[{"value":"private"}]}]},"status":{"phase":"Running","hostIP":"private","containerStatuses":[{"name":"web","ready":true,"restartCount":2,"imageID":"private"}],"conditions":[{"type":"Ready","status":"True","message":"private"}]}}`

func TestKubePolicy(t *testing.T) {
	g := sampleKube(t.TempDir())
	for input, want := range map[string]string{
		"kubectl -n shop get pods":            "kubectl get",
		"kubectl --namespace=shop logs api-1": "kubectl logs",
		"kubectl -n private exec api-1":       "kubectl exec",
		"kubectl -n get private":              "unknown",
	} {
		if got := actionName(strings.Fields(input)); got != want {
			t.Errorf("%s: action %q, want %q", input, got, want)
		}
	}
	for input, path := range map[string]string{
		"get po":                               "/api/v1/namespaces/shop/pods?limit=100",
		"-n shop describe deployment/api":      "/apis/apps/v1/namespaces/shop/deployments/api",
		"get sts db --namespace=shop -o json":  "/apis/apps/v1/namespaces/shop/statefulsets/db",
		"get jobs":                             "/apis/batch/v1/namespaces/shop/jobs?limit=100",
		"get cj":                               "/apis/batch/v1/namespaces/shop/cronjobs?limit=100",
		"get rs api":                           "/apis/apps/v1/namespaces/shop/replicasets/api",
		"describe ds/monitor":                  "/apis/apps/v1/namespaces/shop/daemonsets/monitor",
		"logs api-1":                           "/api/v1/namespaces/shop/pods/api-1/log?limitBytes=16384&sinceSeconds=900&tailLines=50",
		"logs pod/api-1 --tail 100 --since=1h": "/api/v1/namespaces/shop/pods/api-1/log?limitBytes=16384&sinceSeconds=3600&tailLines=100",
		"logs pod/api-1 -n shop -c web --tail=10 --since 5m --previous": "/api/v1/namespaces/shop/pods/api-1/log?container=web&limitBytes=16384&previous=true&sinceSeconds=300&tailLines=10",
	} {
		r, err := g.parse(strings.Fields("kubectl " + input))
		if err != nil || r.path != path {
			t.Errorf("%s: %q, %v", input, r.path, err)
		}
	}
	for _, input := range []string{"get secrets", "get configmaps", "get namespaces", "get nodes", "get pods -A", "get pods -n other", "get pods --namespace shop -n other", "get pod ..", "get pod/api-1/log", "get pods --raw=/api", "get pods --server=x", "get pods --as=admin", "get pods --kubeconfig=x", "get pods --context=dev", "get pods -o yaml", "get pods -w", "get pods --token=secret", "exec api-1 sh", "apply -f file", "delete pods web", "patch pod web", "auth can-i get", "port-forward pod/x 80", "logs deploy/api", "logs api-1 -f", "logs api-1 --tail=-1", "logs api-1 --tail=101", "logs api-1 --since 61m", "logs api-1 --since=0s", "logs api-1 --since=5m --since=1h", "logs api-1 --limit-bytes=20000", "logs api-1 --all-containers", "logs api-1 -c x?y", "logs api-1 --container web -c admin", "logs api-1 -n other", "logs pod/../private", "logs %2e%2e", "logs api-1 --previous=false"} {
		if _, err := g.parse(strings.Fields("kubectl " + input)); !errors.Is(err, errDenied) {
			t.Errorf("accepted %q", input)
		}
	}
	g.Logs = false
	if _, err := g.parse([]string{"kubectl", "logs", "api-1"}); requestCode(err) != "scope" {
		t.Fatal(err)
	}
}

func TestKubeProjection(t *testing.T) {
	g := sampleKube(t.TempDir())
	parse := func(s string) kubeRequest {
		t.Helper()
		r, err := g.parse(strings.Fields("kubectl " + s))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	pod := parse("get pod api-1")
	raw, err := pod.project([]byte(podFixture))
	if err != nil || bytes.Contains(raw, []byte("private")) || !bytes.Contains(raw, []byte(`"restartCount":2`)) {
		t.Fatal(string(raw), err)
	}
	for _, part := range []string{"shop", "Pod", "api-1", "v1"} {
		if data, err := pod.project([]byte(strings.ReplaceAll(podFixture, part, "other"))); err == nil || data != nil {
			t.Fatal(part)
		}
	}
	stuck := strings.Replace(podFixture, `"imageID":"private"`, `"state":{"waiting":{"reason":"CrashLoopBackOff","message":"private"}},"lastState":{"terminated":{"reason":"OOMKilled","exitCode":137,"message":"private"}}`, 1)
	stuck = strings.Replace(stuck, `"conditions":[`, `"reason":"private","conditions":[{"type":"private.example/ready","status":"False"},`, 1)
	stuck = strings.Replace(stuck, `"annotations":`, `"ownerReferences":[{"kind":"ReplicaSet","apiVersion":"apps/v1","name":"api-rs","controller":true,"uid":"private"},{"kind":"Secret","apiVersion":"v1","name":"private","controller":true}],"annotations":`, 1)
	raw, err = pod.project([]byte(stuck))
	if err != nil || bytes.Contains(raw, []byte("private")) || !bytes.Contains(raw, []byte("api-rs")) || !bytes.Contains(raw, []byte("CrashLoopBackOff")) || !bytes.Contains(raw, []byte("OOMKilled")) || !bytes.Contains(raw, []byte(`"exitCode":137`)) {
		t.Fatal(string(raw), err)
	}
	list := parse("get pods")
	items := strings.Repeat(podFixture+",", 100) + podFixture
	raw, err = list.project([]byte(`{"kind":"PodList","apiVersion":"v1","items":[` + items + "]}"))
	if err != nil || bytes.Count(raw, []byte("api-1")) != 100 || !bytes.Contains(raw, []byte(`"_permitTruncated":true`)) {
		t.Fatal(err)
	}
	logs := parse("logs api-1 --tail=2")
	raw, err = logs.project([]byte("discard\nhello\nworld\n"))
	if err != nil || !bytes.Contains(raw, []byte(`["hello","world"]`)) || bytes.Contains(raw, []byte("discard")) {
		t.Fatal(string(raw), err)
	}
	raw, err = logs.project(bytes.Repeat([]byte("a"), logBytes+100))
	if err != nil || !bytes.Contains(raw, []byte(`"_permitTruncated":true`)) || bytes.Contains(raw, bytes.Repeat([]byte("a"), logBytes+1)) {
		t.Fatal(err)
	}
}

func TestKubeJournalAndRevocation(t *testing.T) {
	home := t.TempDir()
	g := sampleKube(home)
	if err := writeGrant(home, "kubectl", g.Name, g); err != nil {
		t.Fatal(err)
	}
	if err := writeGrant(home, "kubectl", g.Name, sampleKube(home)); err == nil {
		t.Fatal("overwrote a grant")
	}
	for _, args := range [][]string{{"list"}, {"show", "web"}} {
		var out bytes.Buffer
		if err := kubeHost(home, t.TempDir(), args, &out); err != nil || !strings.Contains(out.String(), "shop") {
			t.Fatal(args, out.String(), err)
		}
	}
	j, err := openSessionJournal(home, t.TempDir(), sessionInfo{Provider: "kubectl", Agent: "sh"})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	k := &kubeSession{grant: g, home: home, read: func(ctx context.Context, path string) ([]byte, error) {
		calls++
		return []byte("private log detail"), nil
	}}
	h := k.handler(context.Background())
	for _, cmd := range []string{"sts get-caller-identity", "mysql scope", "kubectl get secrets", "kubectl logs private -n other"} {
		if _, err := h(strings.Fields(cmd), j); !errors.Is(err, errDenied) {
			t.Fatal(err)
		}
	}
	args := []string{"kubectl", "logs", "api-1"}
	if raw, err := h(args, j); err != nil || !bytes.Contains(raw, []byte("private log detail")) {
		t.Fatal(err)
	}
	if err = kubeHost(home, t.TempDir(), []string{"revoke", "web"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err = h(args, j); requestCode(err) != "scope" || calls != 1 {
		t.Fatal(calls, err)
	}
	// Reusing the name cannot reactivate a running session.
	replacement := g
	replacement.Created = g.Created.Add(time.Second)
	if err = writeGrant(home, "kubectl", g.Name, replacement); err != nil {
		t.Fatal(err)
	}
	if _, err = h(args, j); requestCode(err) != "scope" || calls != 1 {
		t.Fatal(calls, err)
	}
	if err = j.close(false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(j.file.Name())
	if err != nil || bytes.Contains(data, []byte("private")) || bytes.Contains(data, []byte("api-1")) {
		t.Fatal("journal leak", err)
	}
	report := readSessions(t, home, false)
	if len(report.Sessions) != 1 || report.Sessions[0].Reads != 1 || report.Sessions[0].Blocked != 6 || report.Sessions[0].Provider != "kubectl" || !strings.Contains(report.text(), "Kubernetes") {
		t.Fatal(report)
	}
}

// Use an isolated kubeconfig, the installed kubectl and a loopback TLS API.
// Never read the operator's config or contact a real cluster.
func localKubeAPI(t *testing.T, home string) (string, func(string, string), *atomic.Int32) {
	t.Helper()
	cli, err := exec.LookPath("kubectl")
	if err != nil || !slices.Contains(kubectlPaths, cli) {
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
			io.WriteString(w, podFixture)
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
	home, cwd := physicalDir(t), physicalDir(t)
	file, write, calls := localKubeAPI(t, home)
	if err := kubeHost(home, cwd, []string{"save", "web", "--namespace", "shop", "--logs"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	g, err := loadKube(home, "web")
	if err != nil || g.Context != "dev" || !g.Logs {
		t.Fatal(g, err)
	}
	data, _ := json.Marshal(g)
	if bytes.Contains(data, []byte("synthetic")) || bytes.Contains(data, []byte("certificate-authority")) {
		t.Fatal("saved credentials")
	}
	write("other", "synthetic")
	ctx := context.Background()
	k, err := openKube(ctx, home, cwd, g)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(k.protected, file) {
		t.Fatal("custom kubeconfig not protected")
	}
	h := k.handler(ctx)
	for cmd, want := range map[string]string{
		"kubectl get pods/api-1":             "Running",
		"kubectl -n shop get deploy":         `"readyReplicas":2`,
		"kubectl logs api-1 -c web --tail=2": "second",
	} {
		out, err := h(strings.Fields(cmd), nil)
		if err != nil || !bytes.Contains(out, []byte(want)) || bytes.Contains(out, []byte("private")) || bytes.Contains(out, []byte("excluded")) {
			t.Fatal(cmd, string(out), err)
		}
	}
	write("dev", "changed")
	if _, err := h(strings.Fields("kubectl get pods/api-1"), nil); !errors.Is(err, errKubeChanged) || calls.Load() != 3 {
		t.Fatal(err, calls.Load())
	}
}

func TestKubeConfig(t *testing.T) {
	home, cwd := physicalDir(t), physicalDir(t)
	t.Setenv("KUBECONFIG", filepath.Join(home, "config"))
	for _, invalid := range []string{
		"--context dev", "--namespace bad/name", "--namespace shop --context=",
		"--namespace shop --namespace wrong", "--namespace shop --context dev --context other",
	} {
		if err := kubeHost(home, cwd, strings.Fields("save web "+invalid), io.Discard); requestCode(err) != "usage" {
			t.Errorf("%s: %v", invalid, err)
		}
	}
	const fixture = `{"current-context":"dev","contexts":[{"name":"dev","context":{"cluster":"local","user":"operator"}}],"clusters":[{"name":"local","cluster":{"server":"https://example.test"}}],"users":[{"name":"operator","user":{"exec":{"command":"aws","interactiveMode":"Never"}}}]}`
	valid := func(data, want string) bool {
		t.Helper()
		var cfg kubeConfig
		if err := json.Unmarshal([]byte(data), &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg.valid(want)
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
	if !kubeSource(home, cwd, file) || !kubeSource(home, home, file) || kubeSource(home, cwd, link) || kubeSource(home, cwd, cwd) || kubeSource(home, cwd, "config") {
		t.Fatal("unexpected kubeconfig source policy")
	}
}

func TestKubeExecAndCA(t *testing.T) {
	home, cwd := physicalDir(t), physicalDir(t)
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
	cert := filepath.Join(physicalDir(t), "ca.pem")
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
	if err := kubeHost(home, cwd, []string{"save", "web", "--context", "dev", "--namespace", "shop"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	g, err := loadKube(home, "web")
	if err != nil || g.Logs || calls.Load() != 0 {
		t.Fatal(err, g, calls.Load())
	}
	ctx := context.Background()
	k, err := openKube(ctx, home, cwd, g)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(k.protected, cert) || !slices.Contains(k.protected, filepath.Join(home, "ca.pem")) {
		t.Fatal("CA symlink and physical target must both be protected")
	}
	h := k.handler(ctx)
	if _, err := h(strings.Fields("kubectl logs api-1"), nil); requestCode(err) != "scope" {
		t.Fatal(err)
	}
	if raw, err := h(strings.Fields("kubectl describe pods/api-1"), nil); err != nil || !bytes.Contains(raw, []byte("Running")) || calls.Load() != 1 {
		t.Fatal(err, string(raw))
	}
}
