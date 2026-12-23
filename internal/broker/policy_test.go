package broker

import (
	"encoding/json"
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
		"", "ecs", "ecs list", "ecs update-service", "s3 cp a b", "s3api get-object", "ssm get-parameter", "secretsmanager get-secret-value", "lambda get-function", "logs filter-log-events", "sts assume-role", "configure export-credentials", "ecr get-login-password", "iam create-user",
		"ecs list-services", "ecs list-services --cluster other", "ecs list-services --cluster demo --cluster demo",
		"ecs describe-services --cluster demo --services a b c d e f g h i j k",
		"ecs describe-services --cluster demo --services api file:///tmp/X",
		"ecs describe-services --cluster demo --services --debug",
		"ecs describe-services --cluster demo --services file:///tmp/X",
		"ecs describe-services --cluster demo --services api;id",
		"ecs describe-services --cluster demo --services api --include TAGS",
		"ecs describe-services --cluster=other --services api",
		"ecs describe-tasks --cluster demo --tasks arn:aws:ecs:eu-central-1:111111111111:task/demo/123",
		"ecs describe-task-definition --task-definition arn:aws:ecs:eu-west-1:000000000000:task-definition/api:1",
		"elbv2 describe-target-health --target-group-arn arn:aws:elasticloadbalancing:eu-central-1:111111111111:targetgroup/demo/0123456789abcdef",
		"ecr describe-images --repository-name fileb://foo",
		"logs describe-log-groups --log-group-name-prefix ../../etc",
		"lambda get-function-configuration --function-name arn:aws:lambda:us-east-1:111111111111:function:private",
		"ec2 describe-instances --instance-ids @file",
		"sts get-caller-identity --no-cli-pager --no-cli-pager",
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

func TestBrokerAccountAndProjection(t *testing.T) {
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
	for _, test := range []struct{ op, raw, want string }{
		{"sts get-caller-identity", `{"Account":"000000000000","Arn":"secret","UserId":"secret"}`, "Account"},
		{"lambda list-functions", `{"Functions":[{"FunctionName":"api","Environment":{"Variables":{"TOKEN":"secret"}},"Description":"secret"}],"NextMarker":"secret"}`, "_permitTruncated"},
		{"ecs describe-task-definition", `{"taskDefinition":{"family":"api","containerDefinitions":[{"name":"web","image":"secret","environment":[{"value":"secret"}],"command":["secret"]}]}}`, "web"},
		{"ecs describe-services", `{"services":[{"serviceName":"api","status":"secret free text","events":[{"message":"secret"}],"deployments":[{"rolloutStateReason":"secret","runningCount":0}]}]}`, "runningCount"},
		{"ec2 describe-instances", `{"Reservations":[{"Instances":[{"InstanceId":"i-123","State":{"Name":"running"},"Tags":[{"Value":"secret"}]}]}]}`, "running"},
		{"s3api list-buckets", `{"Buckets":[{"Name":{"bad":"secret"}}],"Owner":{"DisplayName":"secret"}}`, "Buckets"},
	} {
		data, err := testfixture.Scope.Reads()[test.op].Project([]byte(test.raw))
		if err != nil || !json.Valid(data) || strings.Contains(string(data), "secret") || !strings.Contains(string(data), test.want) {
			t.Fatalf("%s: %s %v", test.op, data, err)
		}
	}
}

func TestAllClustersOptIn(t *testing.T) {
	s := testfixture.Scope
	s.Cluster = "*"
	if s.ValidateLocal() != nil {
		t.Fatal("wildcard should be local only")
	}
	for _, line := range []string{
		"ecs describe-tasks --cluster demo --tasks arn:aws:ecs:eu-central-1:000000000000:task/other/123",
		"ecs service-status --cluster *", "ecs list-services --cluster *", "ecs describe-clusters --clusters file://test",
		"ecs service-status --cluster --debug", "ecs list-tasks --cluster other --cluster demo"} {
		if _, err := s.Command(strings.Fields(line)); !errors.Is(err, policy.ErrDenied) {
			t.Fatal(line)
		}
	}
	for _, line := range []string{"ecs list-services --cluster other", "ecs describe-clusters --clusters other", "ecs describe-tasks --cluster other --tasks arn:aws:ecs:eu-central-1:000000000000:task/other/123"} {
		if _, err := s.Command(strings.Fields(line)); err != nil {
			t.Fatal(line, err)
		}
	}
	b := AWS{s, testfixture.Read}
	if _, err := b.Tracked(strings.Fields("ecs service-status --cluster demo"), testfixture.ScopedJournal(t, t.TempDir(), "", b.Scope.Rules("session"))); err != nil || b.Cluster != "*" {
		t.Fatal(err)
	}
}
