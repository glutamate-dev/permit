package aws

import (
	"strings"
	"testing"
)

func TestCanonicalReads(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"ecs describe-services --services api --cluster demo --no-cli-pager --output json --region eu-central-1", "ecs describe-services --cluster demo --services api"},
		{"ecs describe-services --cluster=demo --services api web", "ecs describe-services --cluster demo --services api web"},
		{"ecs describe-tasks --cluster demo --tasks arn:aws:ecs:eu-central-1:000000000000:task/demo/123", "ecs describe-tasks --cluster demo --tasks 123"},
		{"ecs describe-task-definition --task-definition arn:aws:ecs:eu-central-1:000000000000:task-definition/api:42", "ecs describe-task-definition --task-definition api:42"},
		{"logs describe-log-groups --log-group-name-prefix /aws/lambda/", "logs describe-log-groups --log-group-name-prefix /aws/lambda/"},
	} {
		got, err := testScope.Command(strings.Fields(test.input))
		if err != nil || strings.Join(got, " ") != test.want {
			t.Fatal(got, err)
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
		got, err := operations[test.op].Project([]byte(test.raw))
		if err != nil || string(got) != test.want {
			t.Errorf("%s: %s %v", test.op, got, err)
		}
	}
}

func TestPaginationAndGlobalOptions(t *testing.T) {
	for _, line := range []string{
		"--profile other ec2 describe-vpcs", "--region", "--output json", "--region eu-central-1 ec2 describe-vpcs --region eu-central-1",
		"--no-cli-pager sts get-caller-identity --no-cli-pager", "--region us-east-1 ec2 describe-vpcs",
		"ecs list-services --cluster demo --max-items 101", "sts get-caller-identity --max-items 1",
		"ec2 describe-instances --starting-token abc", "eks list-clusters --page-size 1",
	} {
		if _, err := testScope.Command(strings.Fields(line)); err == nil {
			t.Fatal(line)
		}
	}
	for _, n := range []string{"0", "-1", "1.5", "01", "+1", "1001", "--debug", "file://test"} {
		if _, err := testScope.Command([]string{"eks", "list-clusters", "--max-items", n}); err == nil {
			t.Fatal(n)
		}
	}
	got, err := testScope.Command(strings.Fields("--region eu-central-1 --output json --no-cli-pager eks list-clusters --max-items 1000"))
	if err != nil || strings.Join(got, " ") != "eks list-clusters --max-items 1000" {
		t.Fatal(got, err)
	}
	for _, tc := range []struct{ key, body string }{
		{"eks describe-cluster", `{"cluster":{"name":"prod","endpoint":"hidden","certificateAuthority":{"data":"hidden"},"roleArn":"hidden","tags":{"Name":"hidden"}}}`},
		{"cloudformation list-stacks", `{"StackSummaries":[{"StackName":"prod","TemplateDescription":"hidden","StackStatusReason":"hidden"}],"NextToken":"hidden"}`},
		{"ec2 describe-network-interfaces", `{"NetworkInterfaces":[{"NetworkInterfaceId":"eni-abc","Description":"hidden","PrivateIpAddress":"hidden"}]}`},
	} {
		out, err := operations[tc.key].Project([]byte(tc.body))
		if err != nil || strings.Contains(string(out), "hidden") {
			t.Fatal(tc.key, err, string(out))
		}
	}
}

var testScope = Scope{Preset: Metadata, Profile: "test", Account: "000000000000", Region: "eu-central-1", Cluster: "demo"}
