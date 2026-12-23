package kube_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/kube"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestKubePolicy(t *testing.T) {
	g := testfixture.Kube(t.TempDir())
	for input, want := range map[string]string{
		"kubectl -n shop get pods":            "kubectl get",
		"kubectl --namespace=shop logs api-1": "kubectl logs",
		"kubectl -n private exec api-1":       "kubectl exec",
		"kubectl -n get private":              "unknown",
	} {
		if got := access.ActionName(strings.Fields(input)); got != want {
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
		r, err := g.Parse(strings.Fields("kubectl " + input))
		if err != nil || r.Path != path {
			t.Errorf("%s: %q, %v", input, r.Path, err)
		}
	}
	for _, input := range []string{"get secrets", "get configmaps", "get namespaces", "get nodes", "get pods -A", "get pods -n other", "get pods --namespace shop -n other", "get pod ..", "get pod/api-1/log", "get pods --raw=/api", "get pods --server=x", "get pods --as=admin", "get pods --kubeconfig=x", "get pods --context=dev", "get pods -o yaml", "get pods -w", "get pods --token=secret", "exec api-1 sh", "apply -f file", "delete pods web", "patch pod web", "auth can-i get", "port-forward pod/x 80", "logs deploy/api", "logs api-1 -f", "logs api-1 --tail=-1", "logs api-1 --tail=101", "logs api-1 --since 61m", "logs api-1 --since=0s", "logs api-1 --since=5m --since=1h", "logs api-1 --limit-bytes=20000", "logs api-1 --all-containers", "logs api-1 -c x?y", "logs api-1 --container web -c admin", "logs api-1 -n other", "logs pod/../private", "logs %2e%2e", "logs api-1 --previous=false"} {
		if _, err := g.Parse(strings.Fields("kubectl " + input)); !errors.Is(err, policy.ErrDenied) {
			t.Errorf("accepted %q", input)
		}
	}
	g.Logs = false
	if _, err := g.Parse([]string{"kubectl", "logs", "api-1"}); policy.Code(err) != "scope" {
		t.Fatal(err)
	}
}

func TestKubeProjection(t *testing.T) {
	g := testfixture.Kube(t.TempDir())
	parse := func(s string) kube.Request {
		t.Helper()
		r, err := g.Parse(strings.Fields("kubectl " + s))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	pod := parse("get pod api-1")
	raw, err := pod.Project([]byte(testfixture.Pod))
	if err != nil || bytes.Contains(raw, []byte("private")) || !bytes.Contains(raw, []byte(`"restartCount":2`)) {
		t.Fatal(string(raw), err)
	}
	for _, part := range []string{"shop", "Pod", "api-1", "v1"} {
		if data, err := pod.Project([]byte(strings.ReplaceAll(testfixture.Pod, part, "other"))); err == nil || data != nil {
			t.Fatal(part)
		}
	}
	stuck := strings.Replace(testfixture.Pod, `"imageID":"private"`, `"state":{"waiting":{"reason":"CrashLoopBackOff","message":"private"}},"lastState":{"terminated":{"reason":"OOMKilled","exitCode":137,"message":"private"}}`, 1)
	stuck = strings.Replace(stuck, `"conditions":[`, `"reason":"private","conditions":[{"type":"private.example/ready","status":"False"},`, 1)
	stuck = strings.Replace(stuck, `"annotations":`, `"ownerReferences":[{"kind":"ReplicaSet","apiVersion":"apps/v1","name":"api-rs","controller":true,"uid":"private"},{"kind":"Secret","apiVersion":"v1","name":"private","controller":true}],"annotations":`, 1)
	raw, err = pod.Project([]byte(stuck))
	if err != nil || bytes.Contains(raw, []byte("private")) || !bytes.Contains(raw, []byte("api-rs")) || !bytes.Contains(raw, []byte("CrashLoopBackOff")) || !bytes.Contains(raw, []byte("OOMKilled")) || !bytes.Contains(raw, []byte(`"exitCode":137`)) {
		t.Fatal(string(raw), err)
	}
	list := parse("get pods")
	items := strings.Repeat(testfixture.Pod+",", 100) + testfixture.Pod
	raw, err = list.Project([]byte(`{"kind":"PodList","apiVersion":"v1","items":[` + items + "]}"))
	if err != nil || bytes.Count(raw, []byte("api-1")) != 100 || !bytes.Contains(raw, []byte(`"_permitTruncated":true`)) {
		t.Fatal(err)
	}
	logs := parse("logs api-1 --tail=2")
	raw, err = logs.Project([]byte("discard\nhello\nworld\n"))
	if err != nil || !bytes.Contains(raw, []byte(`["hello","world"]`)) || bytes.Contains(raw, []byte("discard")) {
		t.Fatal(string(raw), err)
	}
	raw, err = logs.Project(bytes.Repeat([]byte("a"), kube.LogBytes+100))
	if err != nil || !bytes.Contains(raw, []byte(`"_permitTruncated":true`)) || bytes.Contains(raw, bytes.Repeat([]byte("a"), kube.LogBytes+1)) {
		t.Fatal(err)
	}
}
