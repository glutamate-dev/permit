package main

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

var testScope = scope{Profile: "test", Account: "000000000000", Region: "eu-central-1", Cluster: "demo"}

func TestCatalog(t *testing.T) {
	if len(operations) != 72 {
		t.Fatal("review operations and update expected count")
	}
	for key, op := range operations {
		t.Run(key, func(t *testing.T) {
			args := strings.Fields(key)
			for _, spec := range strings.Fields(op.options) {
				k := strings.TrimSuffix(spec, "?")
				v := "example"
				switch k {
				case "max-items":
					v = "100"
				case "cluster", "clusters":
					v = "demo"
				case "desired-status":
					v = "STOPPED"
				case "target-group-arn":
					v = "arn:aws:elasticloadbalancing:eu-central-1:000000000000:targetgroup/demo/0123456789abcdef"
				}
				args = append(args, "--"+k, v)
			}
			cmd, err := testScope.command(args)
			if err != nil || !slices.Equal(args, cmd) {
				t.Fatalf("%v: %v", cmd, err)
			}
			if op.fields == "" {
				t.Fatal("empty projection")
			}
			e := testScope.explainAWS(args, "checkout")
			if e.Decision != "allow" || e.Action != key || !slices.Equal(e.Actions, []string{op.iam}) || !slices.Equal(e.Fields, strings.Fields(op.fields)) {
				t.Fatal("preview differs from the catalog", e)
			}
			for _, extra := range []string{"--profile alt", "--endpoint-url bad", "--query value", "--cli-input-json file:///path", "--output text", "--debug", "--region us-east-1", "--no-sign-request", "--ca-bundle evil", "--no-verify-ssl", "--generate-cli-skeleton output"} {
				if _, err = testScope.command(append(slices.Clone(args), strings.Fields(extra)...)); err == nil {
					t.Errorf("accepted %s", extra)
				}
			}
		})
	}
}

func TestRefuseBeforeSTS(t *testing.T) {
	b := broker{testScope, func(args ...string) ([]byte, error) {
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
		if _, err := b.execute(strings.Fields(line)); !errors.Is(err, errDenied) {
			t.Errorf("accepted %q: %v", line, err)
		}
	}
	b.Cluster = ""
	if _, err := b.execute(strings.Fields("ecs list-services --cluster demo")); err == nil {
		t.Fatal("cluster without opt-in")
	}
}

func TestCanonicalReads(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"ecs describe-services --services api --cluster demo --no-cli-pager --output json --region eu-central-1", "ecs describe-services --cluster demo --services api"},
		{"ecs describe-services --cluster=demo --services api web", "ecs describe-services --cluster demo --services api web"},
		{"ecs describe-tasks --cluster demo --tasks arn:aws:ecs:eu-central-1:000000000000:task/demo/123", "ecs describe-tasks --cluster demo --tasks 123"},
		{"ecs describe-task-definition --task-definition arn:aws:ecs:eu-central-1:000000000000:task-definition/api:42", "ecs describe-task-definition --task-definition api:42"},
		{"logs describe-log-groups --log-group-name-prefix /aws/lambda/", "logs describe-log-groups --log-group-name-prefix /aws/lambda/"},
	} {
		got, err := testScope.command(strings.Fields(test.input))
		if err != nil || strings.Join(got, " ") != test.want {
			t.Fatal(got, err)
		}
	}
}

func TestBrokerAccountAndProjection(t *testing.T) {
	calls := 0
	b := broker{testScope, func(args ...string) ([]byte, error) { calls++; return fixtureRead(args...) }}
	b.Account = "111111111111"
	if _, err := b.execute([]string{"ecs", "list-clusters"}); err == nil || calls != 1 {
		t.Fatal("did not stop after STS")
	}
	b.scope = testScope
	if _, err := b.execute([]string{"ecs", "list-clusters"}); err != nil || calls != 3 {
		t.Fatal("did not recheck STS", err)
	}
	if _, err := b.execute([]string{"sts", "get-caller-identity"}); err != nil || calls != 4 {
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
		data, err := operations[test.op].project([]byte(test.raw))
		if err != nil || !json.Valid(data) || strings.Contains(string(data), "secret") || !strings.Contains(string(data), test.want) {
			t.Fatalf("%s: %s %v", test.op, data, err)
		}
	}
}

func TestOmittedValuesAreMarked(t *testing.T) {
	for _, test := range []struct{ op, raw, want string }{
		{"cloudwatch describe-alarms", `{"MetricAlarms":[{"AlarmName":"hidden name","StateValue":"ALARM"},{"AlarmName":"hidden two"}]}`, `{"MetricAlarms":[{"StateValue":"ALARM"},{}],"_permitOmitted":["MetricAlarms.AlarmName"]}`},
		{"sqs list-queues", `{"QueueUrls":["https://sqs/a","hidden queue"]}`, `{"QueueUrls":["https://sqs/a"],"_permitOmitted":["QueueUrls"]}`},
		{"s3api list-buckets", `{"Buckets":[{"Name":{"hidden":"hidden"}}]}`, `{"Buckets":[{}],"_permitOmitted":["Buckets.Name"]}`},
		{"ec2 describe-instances", `{"Reservations":[{"Instances":[{"InstanceId":"i-1","State":"hidden"}]}]}`, `{"Reservations":[{"Instances":[{"InstanceId":"i-1"}]}],"_permitOmitted":["Reservations.Instances.State"]}`},
		// Fields outside the catalog, and absent, null or empty ones, are not marked.
		{"lambda list-functions", `{"Functions":[{"FunctionName":"api","Runtime":null,"LastModified":"","Description":"hidden text"}]}`, `{"Functions":[{"FunctionName":"api"}]}`},
	} {
		got, err := operations[test.op].project([]byte(test.raw))
		if err != nil || string(got) != test.want {
			t.Errorf("%s: %s %v", test.op, got, err)
		}
	}
}

func TestAllClustersOptIn(t *testing.T) {
	s := testScope
	s.Cluster = "*"
	if s.validateLocal() != nil || s.validate() == nil {
		t.Fatal("wildcard should be local only")
	}
	for _, line := range []string{
		"ecs describe-tasks --cluster demo --tasks arn:aws:ecs:eu-central-1:000000000000:task/other/123",
		"ecs service-status --cluster *", "ecs list-services --cluster *", "ecs describe-clusters --clusters file://test",
		"ecs service-status --cluster --debug", "ecs list-tasks --cluster other --cluster demo"} {
		if _, err := s.command(strings.Fields(line)); !errors.Is(err, errDenied) {
			t.Fatal(line)
		}
	}
	for _, line := range []string{"ecs list-services --cluster other", "ecs describe-clusters --clusters other", "ecs describe-tasks --cluster other --tasks arn:aws:ecs:eu-central-1:000000000000:task/other/123"} {
		if _, err := s.command(strings.Fields(line)); err != nil {
			t.Fatal(line, err)
		}
	}
	b := broker{s, fixtureRead}
	if _, err := b.execute(strings.Fields("ecs service-status --cluster demo")); err != nil || b.Cluster != "*" {
		t.Fatal(err)
	}
}

func TestPaginationAndGlobalOptions(t *testing.T) {
	for _, line := range []string{
		"--profile other ec2 describe-vpcs", "--region", "--output json", "--region eu-central-1 ec2 describe-vpcs --region eu-central-1",
		"--no-cli-pager sts get-caller-identity --no-cli-pager", "--region us-east-1 ec2 describe-vpcs",
		"ecs list-services --cluster demo --max-items 101", "sts get-caller-identity --max-items 1",
		"ec2 describe-instances --starting-token abc", "eks list-clusters --page-size 1",
	} {
		if _, err := testScope.command(strings.Fields(line)); err == nil {
			t.Fatal(line)
		}
	}
	for _, n := range []string{"0", "-1", "1.5", "01", "+1", "1001", "--debug", "file://test"} {
		if _, err := testScope.command([]string{"eks", "list-clusters", "--max-items", n}); err == nil {
			t.Fatal(n)
		}
	}
	got, err := testScope.command(strings.Fields("--region eu-central-1 --output json --no-cli-pager eks list-clusters --max-items 1000"))
	if err != nil || strings.Join(got, " ") != "eks list-clusters --max-items 1000" {
		t.Fatal(got, err)
	}
	for _, tc := range []struct{ key, body string }{
		{"eks describe-cluster", `{"cluster":{"name":"prod","endpoint":"hidden","certificateAuthority":{"data":"hidden"},"roleArn":"hidden","tags":{"Name":"hidden"}}}`},
		{"cloudformation list-stacks", `{"StackSummaries":[{"StackName":"prod","TemplateDescription":"hidden","StackStatusReason":"hidden"}],"NextToken":"hidden"}`},
		{"ec2 describe-network-interfaces", `{"NetworkInterfaces":[{"NetworkInterfaceId":"eni-abc","Description":"hidden","PrivateIpAddress":"hidden"}]}`},
	} {
		out, err := operations[tc.key].project([]byte(tc.body))
		if err != nil || strings.Contains(string(out), "hidden") {
			t.Fatal(tc.key, err, string(out))
		}
	}
}
