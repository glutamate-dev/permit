package tofucli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glutamate-dev/permit/internal/tofu"
)

// fakeAWS answers for STS, S3 and CloudWatch Logs on this Mac. OpenTofu still
// connects to the real names through Permit's proxy.
type fakeAWS struct {
	mu      sync.Mutex
	objects map[string][]byte
	groups  map[string]bool
	calls   []string
	agents  []string
	server  *httptest.Server
	ca      []byte
}

func startAWS(t *testing.T) *fakeAWS {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Permit test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"*.eu-central-1.amazonaws.com", "*.s3.eu-central-1.amazonaws.com", "*.amazonaws.com"}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeAWS{objects: map[string][]byte{}, groups: map[string]bool{}, ca: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
	f.server = httptest.NewUnstartedServer(f)
	f.server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	return f
}

// attach sends the connections of a workspace to the fake.
func (f *fakeAWS) attach(t *testing.T, w *Workspace) {
	t.Helper()
	write(t, w.path("home/ca.pem"), string(f.ca))
	w.extra = []string{"AWS_CA_BUNDLE=" + w.path("home/ca.pem")}
	w.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, f.server.Listener.Addr().String())
	}
}

func (f *fakeAWS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	service, _, _ := strings.Cut(r.Host, ".")
	target := r.Header.Get("X-Amz-Target")
	f.agents = append(f.agents, r.UserAgent())
	switch {
	case service == "sts":
		f.calls = append(f.calls, "sts")
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprint(w, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::000000000000:user/test</Arn><UserId>AIDATEST</UserId><Account>000000000000</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
	case service == "logs":
		_, action, _ := strings.Cut(target, ".")
		f.calls = append(f.calls, action)
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		var in map[string]any
		json.Unmarshal(body, &in)
		switch action {
		case "CreateLogGroup":
			f.groups[in["logGroupName"].(string)] = true
			fmt.Fprint(w, "{}")
		case "DescribeLogGroups":
			groups := []map[string]any{}
			for name := range f.groups {
				arn := "arn:aws:logs:eu-central-1:000000000000:log-group:" + name
				groups = append(groups, map[string]any{"logGroupName": name, "arn": arn + ":*", "logGroupArn": arn, "logGroupClass": "STANDARD", "creationTime": 1})
			}
			json.NewEncoder(w).Encode(map[string]any{"logGroups": groups})
		default:
			fmt.Fprint(w, `{"tags":{}}`)
		}
	case strings.Contains(r.Host, ".s3."):
		f.calls = append(f.calls, "s3 "+r.Method)
		key := r.URL.Path
		switch r.Method {
		case "PUT":
			f.objects[key] = bytes.Clone(body)
		case "DELETE":
			delete(f.objects, key)
			w.WriteHeader(204)
		default:
			if data, ok := f.objects[key]; ok {
				w.Write(data)
			} else if key == "/" {
				fmt.Fprint(w, `<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsTruncated>false</IsTruncated></ListBucketResult>`)
			} else {
				w.WriteHeader(404)
				fmt.Fprint(w, `<Error><Code>NoSuchKey</Code></Error>`)
			}
		}
	default:
		f.calls = append(f.calls, "unknown "+r.Host)
		w.WriteHeader(400)
	}
}

// apply runs everything from a fresh copy to the finished change.
func apply(t *testing.T, w *Workspace) {
	t.Helper()
	ctx := context.Background()
	if err := w.Prepare(ctx, fake); err != nil {
		t.Fatal(err, failure(err))
	}
	if _, err := w.Plan(ctx, fake, true); err != nil {
		t.Fatal(err, failure(err))
	}
	if err := w.Apply(ctx, fake); err != nil {
		t.Fatal(err, failure(err))
	}
}

func TestNativeStateInS3(t *testing.T) {
	t.Parallel()
	aws := startAWS(t)
	src := checkout(t, map[string]string{"infra/main.tf": "terraform {\n  backend \"s3\" {}\n}\nresource \"terraform_data\" \"demo\" {\n  input = \"x\"\n}\n"})
	src.Backend = tofu.Backend{Type: "s3", Config: map[string]any{"bucket": "state", "key": "demo.tfstate", "region": "eu-central-1", "use_lockfile": true}}
	w, _ := open(t, src)
	aws.attach(t, w)
	apply(t, w)
	if !bytes.Contains(aws.objects["/demo.tfstate"], []byte("terraform_data")) || len(aws.objects) != 1 {
		t.Error("missing state or a lock left behind", aws.calls)
	}
}

// The AWS provider is too large to download for each test run. Name the
// directory of an unpacked one, such as .terraform/providers of any project.
func TestNativeAWSProvider(t *testing.T) {
	t.Parallel()
	installed := os.Getenv("PERMIT_TEST_AWS_PROVIDER")
	if installed == "" {
		t.Skip("set PERMIT_TEST_AWS_PROVIDER to a providers directory with hashicorp/aws")
	}
	aws := startAWS(t)
	src := checkout(t, map[string]string{"state/x": "", "infra/main.tf": "terraform {\n  required_providers {\n    aws = {\n      source = \"hashicorp/aws\"\n    }\n  }\n}\ndata \"aws_caller_identity\" \"me\" {}\nresource \"aws_cloudwatch_log_group\" \"demo\" {\n  name = \"demo-${data.aws_caller_identity.me.account_id}\"\n}\n"})
	dir := filepath.Join(src.Checkout, "infra")
	if err := os.MkdirAll(filepath.Join(dir, ".terraform"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(installed, filepath.Join(dir, ".terraform/providers")); err != nil {
		t.Fatal(err)
	}
	lock, err := os.ReadFile(filepath.Join(installed, "..", "..", LockFile))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, LockFile), string(lock))
	src.Lock = Digest(lock)
	w, _ := open(t, src)
	aws.attach(t, w)
	start := time.Now()
	apply(t, w)
	t.Log("took", time.Since(start).Round(time.Millisecond), aws.calls)
	if !aws.groups["demo-000000000000"] {
		t.Error("nothing was created", aws.calls)
	}
	// The provider rewrites empty values on its next look. That is no change.
	data, err := w.Plan(context.Background(), fake, false)
	if err != nil {
		t.Fatal(err, failure(err))
	}
	if again, err := tofu.Parse(data); err != nil || !again.Empty() || len(again.Drift) != 0 {
		t.Error("an untouched resource looks changed", again.Text(), err)
	}
	for _, agent := range aws.agents {
		if !strings.Contains(agent, "permit") {
			t.Error("CloudTrail could not tell this request from others", agent)
		}
	}
}
