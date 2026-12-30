package cli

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

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/settings"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestExplainAWS(t *testing.T) {
	t.Setenv("PERMIT_SESSION", "")
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	base := strings.Fields("--preset aws-metadata --account 000000000000 --region eu-central-1 --cluster demo aws")
	for _, tc := range []struct {
		line, decision, code, rule, hint string
	}{
		{"ecs list-services --cluster demo", "allow", "allow", "aws.ecs.list-services", "Catalog"},
		{"--region=eu-central-1 ecs describe-services --services hidden --cluster=demo --query services[0].hidden --output text", "allow", "allow", "aws.ecs.describe-services", "Catalog"},
		{"ecs service-status --cluster demo", "allow", "allow", "aws.ecs.service-status", "Catalog"},
		{"ecs list-services --cluster hidden", "deny", "scope", "aws.ecs.cluster", "outside"},
		{"ecs describe-services --cluster demo --services " + "arn:aws:ecs:eu-central-1:000000000000:" + "service/hidden/api", "deny", "scope", "aws.arn", "ARN"},
		{"--region hidden ec2 describe-vpcs", "deny", "scope", "aws.region", "Region"},
		{"ecs update-service --service hidden", "deny", "policy", "aws.catalog", "changes a lasting setting"},
		{"secretsmanager get-secret-value --secret-id hidden", "deny", "policy", "aws.catalog", "grants access"},
		{"logs filter-log-events --log-group-name hidden", "deny", "policy", "aws.catalog", "stored content"},
		{"rds delete-db-instance --db-instance-identifier hidden", "deny", "policy", "aws.catalog", "deletes something"},
		{"iam attach-role-policy --role-name hidden", "deny", "policy", "aws.catalog", "who has access"},
		{"ecs hidden", "deny", "policy", "aws.catalog", "counts as a change"},
		{"hidden hidden", "deny", "policy", "aws.catalog", "counts as a change"},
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
				err := Explain(argv, w)
				if (err == nil) != (tc.code == "allow") || err != nil && policy.Code(err) != tc.code {
					t.Fatal(err, w.String())
				}
				if !strings.Contains(w.String(), tc.hint) || !strings.Contains(w.String(), tc.rule) ||
					strings.Contains(w.String(), "hidden") || strings.Contains(w.String(), testfixture.Scope.Account) {
					t.Fatal(w.String())
				}
			}
			var e access.Explanation
			if json.Unmarshal(data.Bytes(), &e) != nil || !e.Offline || string(e.Effect) != tc.decision || e.Code != tc.code ||
				(e.ID != tc.rule && e.Condition != tc.rule) || !strings.Contains(text.String(), e.Reason) || !strings.Contains(text.String(), e.Action) {
				t.Fatal(data.String(), text.String())
			}
			if tc.rule != "aws.presentation" && (e.Scope == nil || e.Scope.Source != "hypothetical" || e.Scope.Cluster != "demo") {
				t.Fatal(data.String())
			}
			if e.Effect == "allow" {
				if len(e.Fields) == 0 || len(e.Actions) == 0 {
					t.Fatal(data.String())
				}
				if e.Action == aws.SummaryKey && !slices.Equal(e.Actions, []string{"ecs:ListServices", "ecs:DescribeServices"}) {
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
	if err := Explain([]string{"--help"}, &out); err != nil || !strings.Contains(out.String(), explainUsage) {
		t.Fatal(err, out.String())
	}
	for _, line := range []string{
		"", "--json", "aws", "aws help", "aws ecs list-services --help", "sh hidden", "kubectl get pods", "git push origin main", "--profile hidden aws ecs list-clusters",
		"--cluster demo aws ecs list-clusters", "--region eu-central-1 aws ecs list-clusters",
		"--account 000000000000 aws ecs list-clusters", "--account hidden --region eu-central-1 aws ecs list-clusters",
		"--account 000000000000 --region eu-central-1 --cluster hidden/invalid aws ecs list-clusters",
	} {
		out.Reset()
		if err := Explain(strings.Fields(line), &out); policy.Code(err) != "usage" || out.Len() != 0 || strings.Contains(err.Error(), "hidden") {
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
		err := Explain(strings.Fields("--account 000000000000 --region eu-central-1 "+tc.line), &out)
		if (err == nil) != (tc.code == "allow") || err != nil && policy.Code(err) != tc.code || !strings.Contains(out.String(), tc.want) {
			t.Fatal(tc.line, err, out.String())
		}
	}
}

func TestExplainCheckout(t *testing.T) {
	var out bytes.Buffer
	home, cwd := t.TempDir(), t.TempDir()
	cmd := strings.Fields("aws ecs list-services --cluster demo")
	if err := explainCheckout(home, cwd, cmd, &out, true); err == nil || !strings.Contains(err.Error(), "hypothetical") || out.Len() != 0 {
		t.Fatal(err, out.String())
	}
	s := testfixture.Scope
	s.Profile, s.RoleID = "private-profile", "AROA12345678901234567"
	if _, err := settings.Checkout(home, cwd, &s); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(cwd, "child")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	if err := explainCheckout(home, child, cmd, &out, true); err != nil {
		t.Fatal(err)
	}
	var e access.Explanation
	if err := json.Unmarshal(out.Bytes(), &e); err != nil || e.Code != "allow" || e.Scope == nil ||
		e.Scope.Source != "checkout" || !e.Scope.RolePinned || e.Scope.Account != "0000" ||
		strings.Contains(out.String(), s.Profile) || strings.Contains(out.String(), s.RoleID) {
		t.Fatal(out.String(), err)
	}
	out.Reset()
	if err := explainCheckout(home, child, cmd, &out, false); err != nil || !strings.Contains(out.String(), "role pinned") || strings.Contains(out.String(), s.RoleID) {
		t.Fatal(err, out.String())
	}
	if _, err := os.Stat(filepath.Join(settings.Dir(home), "history")); !os.IsNotExist(err) {
		t.Fatal("preview opened history", err)
	}
	if err := os.Chmod(settings.Dir(home), 0755); err != nil {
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
	s := testfixture.Scope
	s.RoleID = "AROA12345678901234567"
	j, err := audit.Start(home, cwd, "codex", s)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	b := broker.NewAWS(s, func(...string) ([]byte, error) {
		t.Error("preview called AWS")
		return nil, errors.New("unexpected AWS call")
	})
	handle := ipc.Handler(func(args []string) ipc.Reply {
		if strings.Contains(strings.Join(args, " "), "privateQuery") {
			t.Error("client sent query to the broker")
		}
		data, err := b.Handle(args, j)
		if err != nil {
			return ipc.Reply{Error: err.Error()}
		}
		return ipc.Reply{Data: data}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); handle.Serve(ctx, root) }()
	defer func() { cancel(); <-done; j.Close(false) }()
	before, err := j.File.Stat()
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
		err = Explain(strings.Fields("--json aws "+tc.line), &out)
		var e access.Explanation
		if (err == nil) != (tc.code == "allow") || err != nil && policy.Code(err) != tc.code ||
			json.Unmarshal(out.Bytes(), &e) != nil || e.Code != tc.code || e.Scope == nil || e.Scope.Source != "session" ||
			e.Scope.Cluster != "demo" || e.Scope.Account != "" || e.Scope.RolePinned || strings.Contains(out.String(), "privateQuery") {
			t.Fatal(err, out.String())
		}
	}
	if err = Explain(strings.Fields("--account 000000000000 --region eu-central-1 aws ecs list-clusters"), io.Discard); policy.Code(err) != "policy" {
		t.Fatal("overrode the broker's scope", err)
	}
	// The client environment has no authority over the active host binding.
	t.Setenv("PERMIT_MODE", "changes")
	if err = Explain(strings.Fields("aws ecs list-clusters"), io.Discard); err != nil {
		t.Fatal("client environment overrode the broker's AWS decision", err)
	}
	if err = Explain(strings.Fields("changes scope"), io.Discard); policy.Code(err) != "policy" {
		t.Fatal("environment added proposals to a read session", err)
	}
	if after, err := j.File.Stat(); err != nil || before.Size() != after.Size() {
		t.Fatal("preview added a live activity event", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
}

func TestExplainRejectsInvalidReply(t *testing.T) {
	cmd := strings.Fields("aws ecs list-clusters")
	for _, change := range []func(*access.Explanation){
		func(e *access.Explanation) { e.Offline = false },
		func(e *access.Explanation) { e.Scope = nil },
		func(e *access.Explanation) { e.Scope.Source = "checkout" },
		func(e *access.Explanation) { e.Action = "ecs list-services" },
		func(e *access.Explanation) { e.Effect = "deny" },
		func(e *access.Explanation) { e.Code = "unknown" },
		func(e *access.Explanation) { e.Reason = "hidden\x1b[2J" },
		func(e *access.Explanation) { e.Fields = []string{"hidden\n"} },
	} {
		e := access.Explain((access.Grants{AWS: &testfixture.Scope}).Compile(cmd, "session"))
		change(&e)
		if e.ValidReply("ecs list-clusters") {
			t.Fatal("accepted invalid preview", e)
		}
	}
}
