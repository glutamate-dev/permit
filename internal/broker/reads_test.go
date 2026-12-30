package broker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/cli/proxy"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

// A synthetic secret goes in as an argument and comes back in a response. It
// may reach AWS, but neither the agent's output nor any file on the host.
func TestAllReadsRoundTrip(t *testing.T) {
	const secret, argument = "SYNTHETIC-hunter2-Zq81", "synthetic-private-name"
	s := testfixture.Scope
	s.Cluster = "*"
	var calls []string
	b := AWS{s, func(args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		switch args[0] + " " + args[1] {
		case "sts get-caller-identity":
			return testfixture.Read(args...)
		case "lambda get-function-configuration":
			return []byte(`{"FunctionName":"demo","MemorySize":10737418240,"Environment":{"Variables":{"DB_PASSWORD":"` + secret + `"}}}`), nil
		case "rds describe-db-snapshots":
			return nil, errors.New("AWS rds describe-db-snapshots failed with AccessDenied")
		}
		t.Error("unexpected call", args)
		return nil, errors.New("unexpected")
	}}
	path, home := t.TempDir(), t.TempDir()
	dir, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	journal := testfixture.ScopedJournal(t, home, "", b.Scope.Rules("session"))
	go func() { defer close(done); requestHandler(b.Handle).serve(ctx, dir, io.Discard, journal) }()
	t.Cleanup(func() { cancel(); <-done; dir.Close() })

	var out bytes.Buffer
	if err := proxy.Client(path, strings.Fields("lambda get-function-configuration --function-name demo --qualifier "+argument), &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"DB_PASSWORD", "10737418240", "[masked by Permit]", "_permitMasked"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %s", want, out.String())
		}
	}
	out.Reset()
	if err := proxy.Client(path, strings.Fields("lambda get-function-configuration --function-name demo --qualifier "+argument+" --query MemorySize --output text"), &out); err != nil || out.String() != "10737418240\n" {
		t.Error(out.String(), err)
	}
	if err := proxy.Client(path, strings.Fields("rds describe-db-snapshots --db-snapshot-identifier "+argument), &out); err == nil || !strings.Contains(err.Error(), "AccessDenied") {
		t.Error(err)
	}
	before := len(calls)
	for _, line := range []string{"rds delete-db-instance --db-instance-identifier " + argument, "secretsmanager get-secret-value --secret-id " + argument,
		"lambda get-function-configuration --function-name a --endpoint-url http://" + argument} {
		if err := proxy.Client(path, strings.Fields(line), &out); !errors.Is(err, policy.ErrDenied) || strings.Contains(err.Error(), argument) {
			t.Error(line, err)
		}
	}
	if len(calls) != before {
		t.Error("a refused command reached AWS", calls[before:])
	}
	if strings.Contains(out.String(), secret) {
		t.Error("secret in output")
	}
	files := 0
	err = filepath.WalkDir(home, func(name string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(name)
		files++
		// The function's name is reviewed evidence. Nothing else is.
		if !bytes.Contains(data, []byte(`{"kind":"function-name","name":"demo"}`)) || !bytes.Contains(data, []byte(`{"kind":"FunctionName","name":"demo"}`)) {
			t.Error("missing names in", name)
		}
		if bytes.Contains(data, []byte(secret)) || bytes.Contains(data, []byte(argument)) || !bytes.Contains(data, []byte("lambda get-function-configuration")) {
			t.Error("unexpected history in", name)
		}
		return err
	})
	if err != nil || files != 1 {
		t.Error(files, err)
	}
	// Help comes from the catalog.
	out.Reset()
	if err := proxy.Client(path, strings.Fields("rds describe-db-snapshots help"), &out); err != nil || !strings.Contains(out.String(), "--db-snapshot-identifier VALUE") {
		t.Error(out.String(), err)
	}
	out.Reset()
	if err := proxy.Client(path, strings.Fields("rds help"), &out); err != nil || !strings.Contains(out.String(), "describe-db-snapshots") || strings.Contains(out.String(), "delete-db") {
		t.Error(out.String(), err)
	}
}
