package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestExplainAWS(t *testing.T) {
	t.Setenv("PERMIT_SESSION", "")
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	base := strings.Fields("--account 000000000000 --region eu-central-1 --cluster demo aws")
	for _, tc := range []struct {
		line, decision, code, rule, hint string
	}{
		{"ecs list-services --cluster demo", "allow", "allow", "aws.catalog", "Catalog"},
		{"--region=eu-central-1 ecs describe-services --services hidden --cluster=demo --query services[0].hidden --output text", "allow", "allow", "aws.catalog", "Catalog"},
		{"ecs service-status --cluster demo", "allow", "allow", "aws.catalog", "Catalog"},
		{"ecs list-services --cluster hidden", "deny", "scope", "aws.ecs.cluster", "outside"},
		{"ecs describe-services --cluster demo --services " + arnPrefix + "service/hidden/api", "deny", "scope", "aws.arn", "ARN"},
		{"--region hidden ec2 describe-vpcs", "deny", "scope", "aws.region", "Region"},
		{"ecs update-service --service hidden", "deny", "policy", "aws.catalog", "Read-only"},
		{"secretsmanager get-secret-value --secret-id hidden", "deny", "policy", "aws.catalog", "Read-only"},
		{"hidden hidden", "deny", "policy", "aws.catalog", "Read-only"},
		{"ec2 describe-vpcs --endpoint-url=https://hidden", "deny", "policy", "aws.options", "Option"},
		{"--profile hidden ec2 describe-vpcs", "deny", "policy", "aws.options", "Global"},
		{"ecs describe-services --cluster demo", "invalid", "usage", "aws.syntax", "--services"},
		{"ecs describe-services --cluster demo --services a b c d e f g h i j hidden", "invalid", "usage", "aws.ecs.services", "10"},
		{"ecs list-services --cluster demo --cluster hidden", "invalid", "usage", "aws.syntax", "only once"},
		{"ecs list-clusters --max-items=1001", "invalid", "usage", "aws.max-items", "1000"},
		{"ec2 describe-vpcs --query hidden[", "invalid", "usage", "aws.presentation", "JMESPath"},
		{"ec2 describe-vpcs --output hidden", "invalid", "usage", "aws.presentation", "--output"},
	} {
		t.Run(tc.line, func(t *testing.T) {
			argv := slices.Concat(base, strings.Fields(tc.line))
			var text, data bytes.Buffer
			for _, asJSON := range []bool{false, true} {
				w := &text
				if asJSON {
					w = &data
					argv = append([]string{"--json"}, argv...)
				}
				err := explain(argv, w)
				if (err == nil) != (tc.code == "allow") || err != nil && requestCode(err) != tc.code {
					t.Fatal(err, w.String())
				}
				if !strings.Contains(w.String(), tc.hint) || !strings.Contains(w.String(), tc.rule) ||
					strings.Contains(w.String(), "hidden") || strings.Contains(w.String(), testScope.Account) {
					t.Fatal(w.String())
				}
			}
			var e awsExplanation
			if json.Unmarshal(data.Bytes(), &e) != nil || !e.Offline || e.Decision != tc.decision || e.Code != tc.code ||
				e.Rule != tc.rule || !strings.Contains(text.String(), e.Reason) || !strings.Contains(text.String(), e.Action) {
				t.Fatal(data.String(), text.String())
			}
			if tc.rule != "aws.presentation" && (e.Scope == nil || e.Scope.Source != "hypothetical" || e.Scope.Cluster != "demo") {
				t.Fatal(data.String())
			}
			if e.Decision == "allow" {
				if len(e.Fields) == 0 || len(e.Actions) == 0 {
					t.Fatal(data.String())
				}
				if e.Action == summaryKey && !slices.Equal(e.Actions, []string{"ecs:ListServices", "ecs:DescribeServices"}) {
					t.Fatal(data.String())
				}
			} else if len(e.Fields) != 0 || len(e.Actions) != 0 {
				t.Fatal(data.String())
			}
		})
	}
	if files, err := os.ReadDir(os.Getenv("HOME")); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
}

func TestExplainScope(t *testing.T) {
	t.Setenv("PERMIT_SESSION", "")
	t.Setenv("PATH", t.TempDir())
	var out bytes.Buffer
	if err := explain([]string{"--help"}, &out); err != nil || !strings.Contains(out.String(), explainUsage) {
		t.Fatal(err, out.String())
	}
	for _, line := range []string{
		"", "--json", "aws", "aws help", "aws ecs list-services --help", "sh hidden", "--profile hidden aws ecs list-clusters",
		"--cluster demo aws ecs list-clusters", "--region eu-central-1 aws ecs list-clusters",
		"--account 000000000000 aws ecs list-clusters", "--account hidden --region eu-central-1 aws ecs list-clusters",
		"--account 000000000000 --region eu-central-1 --cluster hidden/invalid aws ecs list-clusters",
	} {
		out.Reset()
		if err := explain(strings.Fields(line), &out); requestCode(err) != "usage" || out.Len() != 0 || strings.Contains(err.Error(), "hidden") {
			t.Fatal(line, err, out.String())
		}
	}
	for _, tc := range []struct{ line, code, want string }{
		{"aws ecs list-services", "allow", "default ECS cluster"},
		{"--cluster - aws ecs list-services --cluster demo", "scope", "listing only"},
		{"--cluster - aws ecs list-clusters", "allow", "clusterArns"},
		{"--cluster demo aws ecs list-services", "usage", "Missing --cluster"},
	} {
		out.Reset()
		err := explain(strings.Fields("--account 000000000000 --region eu-central-1 "+tc.line), &out)
		if (err == nil) != (tc.code == "allow") || err != nil && requestCode(err) != tc.code || !strings.Contains(out.String(), tc.want) {
			t.Fatal(tc.line, err, out.String())
		}
	}
}

func TestExplainCheckout(t *testing.T) {
	var out bytes.Buffer
	home, cwd := t.TempDir(), t.TempDir()
	cmd := strings.Fields("ecs list-services --cluster demo")
	if err := explainCheckout(home, cwd, cmd, &out, true); err == nil || !strings.Contains(err.Error(), "hypothetical") || out.Len() != 0 {
		t.Fatal(err, out.String())
	}
	s := testScope
	s.Profile, s.RoleID = "private-profile", "AROA12345678901234567"
	if _, err := settings(home, cwd, &s); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(cwd, "child")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	if err := explainCheckout(home, child, cmd, &out, true); err != nil {
		t.Fatal(err)
	}
	var e awsExplanation
	if err := json.Unmarshal(out.Bytes(), &e); err != nil || e.Code != "allow" || e.Scope == nil ||
		e.Scope.Source != "checkout" || !e.Scope.RolePinned || e.Scope.Account != "0000" ||
		strings.Contains(out.String(), s.Profile) || strings.Contains(out.String(), s.RoleID) {
		t.Fatal(out.String(), err)
	}
	out.Reset()
	if err := explainCheckout(home, child, cmd, &out, false); err != nil || !strings.Contains(out.String(), "role pinned") || strings.Contains(out.String(), s.RoleID) {
		t.Fatal(err, out.String())
	}
	if _, err := os.Stat(filepath.Join(settingsDir(home), "history")); !os.IsNotExist(err) {
		t.Fatal("preview opened history", err)
	}
	if err := os.Chmod(settingsDir(home), 0755); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := explainCheckout(home, child, cmd, &out, false); err == nil || out.Len() != 0 {
		t.Fatal("used untrusted settings", err, out.String())
	}
}

func TestExplainActiveSession(t *testing.T) {
	home, cwd, dir := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("PERMIT_SESSION", dir)
	t.Setenv("PERMIT_ECS_CLUSTER", "*")
	t.Setenv("PERMIT_MODE", "live")
	s := testScope
	s.RoleID = "AROA12345678901234567"
	j, err := startJournal(home, cwd, "codex", s)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	b := broker{s, func(...string) ([]byte, error) {
		t.Error("preview called AWS")
		return nil, errors.New("unexpected AWS call")
	}}
	handle := requestHandler(func(args []string, j *journal) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "privateQuery") {
			t.Error("client sent query to the broker")
		}
		return b.handleAWS(args, j)
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); handle.serve(ctx, root, io.Discard, j) }()
	defer func() { cancel(); <-done; j.close(false) }()
	before, err := j.file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ line, code string }{
		{"ecs list-services --cluster demo --query privateQuery --output text", "allow"},
		{"ecs list-services --cluster other", "scope"},
		{"ecs update-service --service hidden", "policy"},
		{"ecs list-services", "usage"},
	} {
		var out bytes.Buffer
		err = explain(strings.Fields("--json aws "+tc.line), &out)
		var e awsExplanation
		if (err == nil) != (tc.code == "allow") || err != nil && requestCode(err) != tc.code ||
			json.Unmarshal(out.Bytes(), &e) != nil || e.Code != tc.code || e.Scope == nil || e.Scope.Source != "session" ||
			e.Scope.Cluster != "demo" || e.Scope.Account != "" || e.Scope.RolePinned || strings.Contains(out.String(), "privateQuery") {
			t.Fatal(err, out.String())
		}
	}
	if err = explain(strings.Fields("--account 000000000000 --region eu-central-1 aws ecs list-clusters"), io.Discard); requestCode(err) != "policy" {
		t.Fatal("overrode the broker's scope", err)
	}
	for _, mode := range []string{"changes", "kubectl", "mysql", "redshift"} {
		t.Setenv("PERMIT_MODE", mode)
		if err = explain(strings.Fields("aws ecs list-clusters"), io.Discard); requestCode(err) != "policy" {
			t.Fatal("allowed an AWS preview in a different session", mode, err)
		}
	}
	if after, err := j.file.Stat(); err != nil || before.Size() != after.Size() {
		t.Fatal("preview added a live activity event", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
}

func TestExplainRejectsInvalidReply(t *testing.T) {
	cmd := strings.Fields("ecs list-clusters")
	for _, change := range []func(*awsExplanation){
		func(e *awsExplanation) { e.Offline = false },
		func(e *awsExplanation) { e.Scope = nil },
		func(e *awsExplanation) { e.Scope.Source = "checkout" },
		func(e *awsExplanation) { e.Action = "ecs list-services" },
		func(e *awsExplanation) { e.Decision = "deny" },
		func(e *awsExplanation) { e.Code = "unknown" },
		func(e *awsExplanation) { e.Reason = "hidden\x1b[2J" },
		func(e *awsExplanation) { e.Fields = []string{"hidden\n"} },
	} {
		e := testScope.explainAWS(cmd, "session")
		change(&e)
		if e.validReply(cmd) {
			t.Fatal("accepted invalid preview", e)
		}
	}
}
