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

const changeDeployment = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"api","namespace":"shop","uid":"uid-23","resourceVersion":"41","generation":10},"spec":{"replicas":2,"template":{"metadata":{"annotations":{"keep":"private"}},"spec":{"containers":[{"name":"web","image":"registry.test/shop/web:v1","env":[{"value":"private"}]}]}}}}`

func TestChangeKube(t *testing.T) {
	home := physicalDir(t)
	g := sampleKube(home)
	if err := writeGrant(home, "kubectl", g.Name, g); err != nil {
		t.Fatal(err)
	}
	raw := changeDeployment
	k := &kubeSession{grant: g, home: home, read: func(ctx context.Context, path string) ([]byte, error) {
		if path != "/apis/apps/v1/namespaces/shop/deployments/api" {
			t.Fatal(path)
		}
		return []byte(raw), nil
	}}
	ctx := context.Background()
	at := time.Now().UTC()
	stamp := at.Format(time.RFC3339Nano)
	calls := 0
	k.patch = func(ctx context.Context, name string, data []byte) ([]byte, error) {
		calls++
		var ops []patchOperation
		if name != "api" || json.Unmarshal(data, &ops) != nil || len(ops) != 3 || ops[2].Op != "add" ||
			ops[2].Path != "/spec/template/metadata/annotations/kubectl.kubernetes.io~1restartedAt" || ops[2].Value != stamp ||
			bytes.Contains(data, []byte("private")) {
			t.Fatal(string(data))
		}
		out := strings.NewReplacer(`"41"`, `"42"`, `"generation":10`, `"generation":11`).Replace(raw)
		return []byte(strings.Replace(out, `"keep":`, `"kubectl.kubernetes.io/restartedAt":"`+stamp+`","keep":`, 1)), nil
	}
	for _, s := range []string{"kube api replicas=2", "kube api image:web=other/web:v2", "kube api image:other=registry.test/shop/web:v2", "kube api image:web=registry.test/shop/web:v1"} {
		if _, err := k.inspectChange(ctx, testSpec(t, s), at); err == nil {
			t.Fatal(s)
		}
	}
	s := testSpec(t, "kube api restart")
	for _, from := range []string{`"uid-23"`, `"41"`, `"shop"`, `"Deployment"`, `"api"`} {
		raw = strings.Replace(changeDeployment, from, `""`, 1)
		if _, err := k.inspectChange(ctx, s, at); err == nil {
			t.Fatal(from)
		}
	}
	raw = strings.Replace(changeDeployment, `"replicas":2`, `"replicas":2,"strategy":{"type":"Recreate"}`, 1)
	x, err := k.inspectChange(ctx, s, at)
	if err != nil || calls != 0 {
		t.Fatal(err, calls)
	}
	details := strings.Join(x.preview.Details, " ")
	if !strings.Contains(details, "WARNING") || !strings.Contains(details, "registry.test/shop/web:v1") || strings.Contains(details, "private") {
		t.Fatal(details)
	}
	if err = x.apply(); err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
	if err = kubeHost(home, physicalDir(t), []string{"revoke", "web"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err = x.apply(); !errors.Is(err, errDrift) || calls != 1 {
		t.Fatal("revocation", err, calls)
	}
}

// The installed kubectl performs real discovery and a conditional JSON Patch,
// exclusively against the local TLS test server with a synthetic login.
func localChangeKube(t *testing.T, home, cwd string) (*kubeSession, *atomic.Int32) {
	return changeKubeServer(t, home, cwd, "")
}

func changeKubeServer(t *testing.T, home, cwd, mode string) (*kubeSession, *atomic.Int32) {
	t.Helper()
	if cli, err := exec.LookPath("kubectl"); err != nil || !slices.Contains(kubectlPaths, cli) {
		t.Skip("requires trusted kubectl")
	}
	var patches atomic.Int32
	initial := changeDeployment
	updated := strings.NewReplacer(`"41"`, `"42"`, `"replicas":2`, `"replicas":3`, "web:v1", "web:v2", `"generation":10`, `"generation":11`).Replace(initial)
	restored := strings.NewReplacer(`"41"`, `"44"`, `"generation":10`, `"generation":12`).Replace(initial)
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer synthetic" {
			t.Error("wrong authentication")
			w.WriteHeader(403)
			return
		}
		group := `{"name":"apps","versions":[{"groupVersion":"apps/v1","version":"v1"}],"preferredVersion":{"groupVersion":"apps/v1","version":"v1"}}`
		switch r.Method + " " + r.URL.Path {
		case "GET /api", "GET /api/":
			io.WriteString(w, `{"kind":"APIVersions","apiVersion":"v1","versions":["v1"]}`)
		case "GET /apis", "GET /apis/":
			io.WriteString(w, `{"kind":"APIGroupList","apiVersion":"v1","groups":[`+group+`]}`)
		case "GET /api/v1":
			io.WriteString(w, `{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"v1","resources":[]}`)
		case "GET /apis/apps/v1":
			io.WriteString(w, `{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"apps/v1","resources":[{"name":"deployments","singularName":"deployment","namespaced":true,"kind":"Deployment","verbs":["get","patch"]}]}`)
		case "GET /apis/apps/v1/namespaces/shop/deployments/api":
			body := initial
			if patches.Load() == 1 && mode != "denied" {
				body = strings.Replace(updated, `"42"`, `"43"`, 1)
				if mode == "drift" {
					body = strings.Replace(body, `"generation":11`, `"generation":12`, 1)
				}
			} else if patches.Load() == 2 {
				body = restored
			}
			var d deploymentState
			if err := json.Unmarshal([]byte(body), &d); err != nil {
				t.Error(err)
				w.WriteHeader(500)
				return
			}
			n := *d.Spec.Replicas
			status := fmt.Sprintf(`"observedGeneration":%d,"replicas":%d,"updatedReplicas":%d,"readyReplicas":%d,"availableReplicas":%d`, d.Metadata.Generation, n, n, n, n)
			if mode == "failed" && patches.Load() == 1 {
				status = `"observedGeneration":11,"replicas":3,"conditions":[{"type":"Progressing","status":"False","reason":"ProgressDeadlineExceeded"}]`
			}
			body = strings.TrimSuffix(body, "}") + `,"status":{` + status + `}}`
			io.WriteString(w, body)
		case "PATCH /apis/apps/v1/namespaces/shop/deployments/api":
			n := patches.Add(1)
			rv, replicas, image := "41", float64(3), "registry.test/shop/web:v2"
			if n == 2 {
				rv, replicas, image = "43", float64(2), "registry.test/shop/web:v1"
			}
			var ops []patchOperation
			if n > 2 || r.Header.Get("Content-Type") != "application/json-patch+json" || json.NewDecoder(r.Body).Decode(&ops) != nil || len(ops) != 4 ||
				ops[0] != (patchOperation{"test", "/metadata/uid", "uid-23"}) ||
				ops[1] != (patchOperation{"test", "/metadata/resourceVersion", rv}) ||
				ops[2] != (patchOperation{"replace", "/spec/replicas", replicas}) ||
				ops[3] != (patchOperation{"replace", "/spec/template/spec/containers/0/image", image}) {
				t.Errorf("unexpected patch %+v", ops)
				w.WriteHeader(400)
				return
			}
			switch {
			case mode == "denied":
				w.WriteHeader(403)
				io.WriteString(w, `{"apiVersion":"v1","kind":"Status","status":"Failure","code":403,"reason":"Forbidden","message":"synthetic rejection"}`)
			case n == 2:
				io.WriteString(w, restored)
			case mode == "lost":
				w.WriteHeader(500)
				io.WriteString(w, `{"apiVersion":"v1","kind":"Status","status":"Failure","code":500,"reason":"InternalError","message":"synthetic ambiguity"}`)
			default:
				io.WriteString(w, updated)
			}
		default:
			t.Error("unexpected request", r.Method, r.URL)
			w.WriteHeader(403)
		}
	}))
	t.Cleanup(api.Close)
	ca := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}))
	file := filepath.Join(home, "fixture-config")
	t.Setenv("KUBECONFIG", file)
	cfg := fmt.Sprintf(`{"apiVersion":"v1","kind":"Config","clusters":[{"name":"local","cluster":{"server":%q,"certificate-authority-data":%q}}],"contexts":[{"name":"dev","context":{"cluster":"local","user":"operator"}}],"users":[{"name":"operator","user":{"token":"synthetic"}}],"current-context":"dev"}`, api.URL, ca)
	if err := os.WriteFile(file, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	if err := kubeHost(home, cwd, []string{"save", "web", "--namespace", "shop"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	g, err := loadKube(home, "web")
	if err != nil {
		t.Fatal(err)
	}
	k, err := openKube(context.Background(), home, cwd, g)
	if err != nil {
		t.Fatal(err)
	}
	return k, &patches
}

const mixedRelease = "kube api replicas=3 image:web=registry.test/shop/web:v2\necs worker desired=3 task=worker:7"

func TestChangeMixedRelease(t *testing.T) {
	home, cwd := physicalDir(t), physicalDir(t)
	ctx := context.Background()
	k, patches := localChangeKube(t, home, cwd)
	ecs := new(changeECSFixture)
	b := ecs.broker(t)
	if _, err := settings(home, cwd, &b.scope); err != nil {
		t.Fatal(err)
	}
	j, err := openSessionJournal(home, cwd, sessionInfo{Provider: "changes", Agent: "codex", Account: "0000", Region: b.Region})
	if err != nil {
		t.Fatal(err)
	}
	defer j.close(false)
	q := newChangeQueue(ctx, j, home, cwd, "codex", k, b)
	f := &changeFixture{q: q}
	r := f.request(t, "propose", mixedRelease)
	review := decideForTest(t, q, r.ID, "approve")
	for _, term := range []string{"registry.test/shop/web:v1", "registry.test/shop/web:v2", "worker:6", "worker:7", "test/worker:stable", "web.environment"} {
		if !strings.Contains(review, term) {
			t.Fatal(review)
		}
	}
	if strings.Contains(review, "private-updated") || strings.Contains(review, "private\"") || strings.Contains(review, "synthetic") || patches.Load() != 0 || len(ecs.writes) > 0 {
		t.Fatal(review)
	}
	q.poll(ctx)
	got := f.request(t, "status", r.ID)
	if got.State != "applied" || patches.Load() != 1 || len(ecs.writes) != 1 {
		t.Fatal(got, patches.Load(), ecs.writes)
	}
	raw, err := os.ReadFile(j.file.Name())
	if err != nil || bytes.Contains(raw, []byte("registry.test")) || bytes.Contains(raw, []byte("synthetic")) {
		t.Fatal("journal leak", err)
	}
}

// Exercise both directions of a mixed rollback through real kubectl and
// restore an ambiguous write only after a new, interactive recovery review.
func TestChangeProviderRecovery(t *testing.T) {
	for _, mode := range []string{"auto", "denied", "lost", "drift", "manual", "revoked", "failed", "ecs failed"} {
		t.Run(mode, func(t *testing.T) {
			home, cwd := physicalDir(t), physicalDir(t)
			k, patches := changeKubeServer(t, home, cwd, mode)
			ctx := context.Background()
			var b *broker
			ecs := &changeECSFixture{stateful: true}
			kubeLine, ecsLine, _ := strings.Cut(mixedRelease, "\n")
			line := kubeLine
			if mode == "auto" || mode == "denied" || mode == "ecs failed" {
				b = ecs.broker(t)
				if _, err := settings(home, cwd, &b.scope); err != nil {
					t.Fatal(err)
				}
				line = mixedRelease
				ecs.denied = mode == "auto"
				ecs.failed = mode == "ecs failed"
				if mode == "denied" {
					line = ecsLine + "\n" + kubeLine
				}
			}
			j, err := openSessionJournal(home, cwd, sessionInfo{Provider: "changes", Agent: "sh"})
			if err != nil {
				t.Fatal(err)
			}
			defer j.file.Close()
			q := newChangeQueue(ctx, j, home, cwd, "sh", k, b)
			f := &changeFixture{q: q}
			r := f.request(t, "propose", line)
			decideForTest(t, q, r.ID, "approve")
			q.poll(ctx)
			got := f.request(t, "status", r.ID)
			if err = j.close(false); err != nil {
				t.Fatal(err)
			}
			if mode == "ecs failed" {
				if got.State != "rolled_back" || got.Results[1].State != "rollout_failed" || got.Results[1].Rollback != "rolled_back" || got.Results[0].Rollback != "rolled_back" || patches.Load() != 2 || len(ecs.writes) != 2 || ecs.applied {
					t.Fatal(got, patches.Load(), ecs.writes)
				}
				return
			}
			if b != nil {
				if got.State != "rolled_back" || got.Results[1].State != "denied" || patches.Load()+int32(len(ecs.writes)) != 3 || ecs.applied {
					t.Fatal(got, patches.Load(), ecs.writes)
				}
				return
			}
			if mode == "failed" {
				if got.State != "rolled_back" || got.Results[0].State != "rollout_failed" || got.Results[0].Rollback != "rolled_back" || patches.Load() != 2 {
					t.Fatal(got, patches.Load())
				}
				return
			}
			want := "applied"
			if mode == "lost" || mode == "drift" {
				want = "unconfirmed"
			}
			if patches.Load() != 1 || got.State != want {
				t.Fatal(got, patches.Load())
			}
			if mode == "revoked" {
				if err = kubeHost(home, cwd, []string{"revoke", "web"}, io.Discard); err != nil {
					t.Fatal(err)
				}
			}
			var out bytes.Buffer
			err = manualRollback(home, r.ID, rollbackLine(r.ID), &out, recoveryQueue)
			if mode == "drift" || mode == "revoked" {
				if err == nil || patches.Load() != 1 {
					t.Fatal("unsafe restore", err, patches.Load())
				}
			} else if err != nil || patches.Load() != 2 || !strings.Contains(out.String(), "rolled_back") {
				t.Fatal(err, patches.Load(), out.String())
			}
		})
	}
}

func TestChangeKubeReadiness(t *testing.T) {
	const failed = `"conditions":[{"type":"Progressing","status":"False","reason":"ProgressDeadlineExceeded"}]`
	const counts = `"replicas":2,"updatedReplicas":2,"readyReplicas":2,"availableReplicas":2`
	for _, tc := range []struct {
		name, status string
		count        int
		want         workloadState
	}{
		{"not observed", `{}`, 2, progressing},
		{"old failure", `{"observedGeneration":9,` + failed + `}`, 2, progressing},
		{"old healthy", `{"observedGeneration":9,` + counts + `}`, 2, progressing},
		{"unavailable", `{"observedGeneration":10,"replicas":2,"readyReplicas":2,"updatedReplicas":2}`, 2, progressing},
		{"terminating", `{"observedGeneration":10,` + counts + `,"terminatingReplicas":1}`, 2, progressing},
		{"failed", `{"observedGeneration":10,` + failed + `}`, 2, rolloutFailed},
		{"early failure", `{"observedGeneration":10,"conditions":[{"type":"Progressing","status":"False","reason":"ReplicaSetCreateError"}]}`, 2, rolloutFailed},
		{"conflict", `{"observedGeneration":10,` + counts + `,` + failed + `}`, 2, checkUnknown},
		{"future", `{"observedGeneration":11,` + counts + `}`, 2, checkUnknown},
		{"negative", `{"observedGeneration":10,"updatedReplicas":-1}`, 2, checkUnknown},
		{"complete", `{"observedGeneration":10,` + counts + `}`, 2, ready},
		{"zero", `{"observedGeneration":10}`, 0, ready},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var d deploymentState
			d.Spec.Replicas = &tc.count
			d.Metadata.Generation = 10
			if err := json.Unmarshal([]byte(tc.status), &d.Status); err != nil {
				t.Fatal(err)
			}
			if got := d.readiness(); got != tc.want {
				t.Fatal(got)
			}
		})
	}
}

func TestChangeKubeDegraded(t *testing.T) {
	home := physicalDir(t)
	g := sampleKube(home)
	if err := writeGrant(home, "kubectl", g.Name, g); err != nil {
		t.Fatal(err)
	}
	live := changeDeployment
	k := &kubeSession{grant: g, home: home, read: func(context.Context, string) ([]byte, error) { return []byte(live), nil }}
	ctx := context.Background()
	s := testSpec(t, "kube api replicas=3")
	at := time.Now()
	x, err := k.inspectChange(ctx, s, at)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{{"uid-23", "uid-24"}, {"web:v1", "web:v3"}, {`"replicas":2`, `"replicas":1`}, {`"generation":10`, `"generation":11`}} {
		live = strings.Replace(changeDeployment, change[0], change[1], 1)
		other, err := k.inspectChange(ctx, s, at)
		if err != nil || changeDigest(other.preview) == changeDigest(x.preview) {
			t.Fatal(change, err)
		}
	}
	live = strings.Replace(changeDeployment, `"41"`, `"42"`, 1)
	live = strings.TrimSuffix(live, "}") + `,"status":{"observedGeneration":10,"conditions":[{"type":"Progressing","status":"False","reason":"ProgressDeadlineExceeded"}]}}`
	k.patch = func(ctx context.Context, name string, data []byte) ([]byte, error) {
		var ops []patchOperation
		if json.Unmarshal(data, &ops) != nil || len(ops) != 3 || ops[1] != (patchOperation{"test", "/metadata/resourceVersion", "42"}) {
			t.Fatal("did not use latest resourceVersion", string(data))
		}
		live = strings.NewReplacer(`"42"`, `"43"`, `"generation":10`, `"generation":11`, `"replicas":2`, `"replicas":3`).Replace(live)
		return []byte(live), nil
	}
	repaired, err := k.inspectChange(ctx, s, at)
	if err != nil || changeDigest(repaired.preview) != changeDigest(x.preview) {
		t.Fatal("status update blocked a repair", err)
	}
	if err = repaired.apply(); err != nil || repaired.observe(ctx) != progressing {
		t.Fatal("stale failure acted on", err)
	}
	live = strings.Replace(live, "uid-23", "uid-24", 1)
	if got := repaired.observe(ctx); got != checkDrift {
		t.Fatal(got)
	}
}
