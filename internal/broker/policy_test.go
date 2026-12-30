package broker

import (
	"errors"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestRefuseBeforeSTS(t *testing.T) {
	b := AWS{testfixture.Scope, func(args ...string) ([]byte, error) {
		t.Fatalf("started AWS for denied input %v", args)
		return nil, nil
	}}
	for _, line := range []string{
		"", "ecs", "ecs list", "ecs update-service", "s3 cp a b", "s3api get-object", "ssm get-parameter", "secretsmanager get-secret-value", "lambda invoke", "logs filter-log-events", "sts assume-role", "configure export-credentials", "ecr get-login-password", "iam create-user",
		"ecs list-services", "ecs list-services --cluster other", "ecs list-services --cluster demo --cluster demo",
		"ecs describe-services --cluster demo --services api file:///tmp/X",
		"ecs describe-services --cluster demo --services --debug",
		"ecs describe-services --cluster demo --services file:///tmp/X",
		"ecs describe-services --cluster=other --services api",
		"ecs describe-tasks --cluster demo --tasks arn:aws:ecs:eu-central-1:111111111111:task/demo/123",
		"ecs describe-task-definition --task-definition arn:aws:ecs:eu-west-1:000000000000:task-definition/api:1",
		"ecr describe-images --repository-name fileb://foo",
		"ec2 describe-instances --filters Name@=file:///tmp/X",
	} {
		if _, err := b.Tracked(strings.Fields(line), testfixture.ScopedJournal(t, t.TempDir(), "", b.Scope.Rules("session"))); !errors.Is(err, policy.ErrDenied) {
			t.Errorf("accepted %q: %v", line, err)
		}
	}
	b.Cluster = ""
	if _, err := b.Tracked(strings.Fields("ecs list-services --cluster demo"), testfixture.ScopedJournal(t, t.TempDir(), "", b.Scope.Rules("session"))); err == nil {
		t.Fatal("cluster without opt-in")
	}
}

func TestAccountIsCheckedBeforeEveryRead(t *testing.T) {
	calls := 0
	b := AWS{testfixture.Scope, func(args ...string) ([]byte, error) { calls++; return testfixture.Read(args...) }}
	b.Account = "111111111111"
	if _, err := b.Tracked([]string{"ecs", "list-clusters"}, testfixture.ScopedJournal(t, t.TempDir(), "", b.Scope.Rules("session"))); err == nil || calls != 1 {
		t.Fatal("did not stop after STS")
	}
	b.Scope = testfixture.Scope
	if _, err := b.Tracked([]string{"ecs", "list-clusters"}, testfixture.ScopedJournal(t, t.TempDir(), "", b.Scope.Rules("session"))); err != nil || calls != 3 {
		t.Fatal("did not recheck STS", err)
	}
	if _, err := b.Tracked([]string{"sts", "get-caller-identity"}, testfixture.ScopedJournal(t, t.TempDir(), "", b.Scope.Rules("session"))); err != nil || calls != 4 {
		t.Fatal("duplicated STS", err)
	}
}

func TestAllClustersOptIn(t *testing.T) {
	s := testfixture.Scope
	s.Cluster = "*"
	if s.ValidateLocal() != nil {
		t.Fatal("wildcard should be local only")
	}
	b := AWS{s, testfixture.Read}
	if _, err := b.Tracked(strings.Fields("ecs service-status --cluster demo"), testfixture.ScopedJournal(t, t.TempDir(), "", b.Scope.Rules("session"))); err != nil || b.Cluster != "*" {
		t.Fatal(err)
	}
}
