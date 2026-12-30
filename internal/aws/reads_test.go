package aws

import (
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/policy"
)

var scope = Scope{Profile: "test", Account: "000000000000", Region: "eu-central-1", Cluster: "*"}

const ecsARN = "arn:aws:ecs:eu-central-1:000000000000:"

func TestReads(t *testing.T) {
	for line, want := range map[string]string{
		"rds describe-db-snapshots":                                           "rds describe-db-snapshots --max-items=1000",
		"--region eu-central-1 iam list-roles --max-items 5":                  "iam list-roles --max-items=5",
		"--output json --no-cli-pager eks list-clusters":                      "eks list-clusters --max-items=1000",
		"ec2 describe-instances --max-results 5 --output=json":                "ec2 describe-instances --max-results=5",
		"ec2 describe-instances --starting-token abc --no-paginate":           "ec2 describe-instances --starting-token=abc --max-items=1000",
		"ecs describe-services --cluster any --services a b":                  "ecs describe-services --cluster=any --services a b",
		"s3api get-bucket-policy --bucket demo":                               "s3api get-bucket-policy --bucket=demo",
		"cloudwatch describe-alarms --alarm-names one two --no-cli-pager":     "cloudwatch describe-alarms --alarm-names one two --max-items=1000",
		"resourcegroupstaggingapi get-resources --tag-filters Key=a,Values=b": "resourcegroupstaggingapi get-resources --tag-filters Key=a,Values=b --max-items=1000",
	} {
		r, d := scope.Compile(strings.Fields(line), "session")
		if d.Effect != policy.Allow || d.ID != ReadsID || strings.Join(r.Command, " ") != want || !d.Valid() {
			t.Errorf("%s: %q %+v", line, r.Command, d)
		}
	}
	for line, code := range map[string]string{
		"rds modify-db-instance --db-instance-identifier hidden": "policy", "iam attach-role-policy --role-name hidden": "policy",
		"rds delete-db-instance": "policy", "ecs run-task": "policy", "secretsmanager get-secret-value --secret-id hidden": "policy",
		"ssm get-parameter --name hidden": "policy", "logs filter-log-events": "policy", "s3api get-object --bucket hidden": "policy",
		"s3 cp s3://hidden .": "policy", "configure list": "policy", "hidden hidden": "policy", "ecs hidden": "policy",
		"ecs wait services-stable --cluster hidden": "policy", "s3 ls": "policy", "configure export-credentials": "policy",
		"ecr get-login-password": "policy", "lambda get-function --function-name hidden --qualifier": "usage",
		"rds describe-db-snapshots --endpoint-url https://hidden": "scope", "--profile hidden rds describe-db-snapshots": "policy",
		"rds describe-db-snapshots --profile hidden": "scope", "rds describe-db-snapshots --region us-east-1": "scope",
		"--region us-east-1 rds describe-db-snapshots": "scope", "rds describe-db-snapshots --output hidden": "usage",
		"rds describe-db-snapshots --db-snap hidden": "usage", "iam list-roles --path-prefix file:///hidden": "usage",
		"iam list-roles --cli-input-json hidden": "usage", "ec2 describe-instances --instance-ids i-1 --instance-ids i-2": "usage",
		"": "usage", "ecs": "usage", "--region": "usage", "sts get-caller-identity --max-items 1": "usage",
	} {
		r, d := scope.Compile(strings.Fields(line), "session")
		if d.Code != code || r.Command != nil || r.Requested != nil || strings.Contains(d.Reason+d.Action, "hidden") || !d.Valid() {
			t.Errorf("%s: %+v", line, d)
		}
	}
}

func TestIdentityAndSummary(t *testing.T) {
	if r, d := scope.Compile([]string{"sts", "get-caller-identity"}, "session"); r.Key() != IdentityKey || d.ID != "aws.sts.get-caller-identity" || d.Effect != policy.Allow {
		t.Error(r, d)
	}
	for line, want := range map[string]string{
		"ecs service-status":                                    "default",
		"ecs service-status --cluster demo":                     "demo",
		"--region eu-central-1 ecs service-status --cluster=x":  "x",
		"ecs service-status --cluster " + ecsARN + "cluster/ab": "ab",
	} {
		r, d := scope.Compile(strings.Fields(line), "session")
		if d.Effect != policy.Allow || d.ID != "aws.ecs.service-status" || !slices.Equal(r.Command, []string{"ecs", "service-status", "--cluster", want}) ||
			!slices.Equal(r.Requested, []policy.Resource{{Kind: "cluster", Name: want}}) {
			t.Error(line, r, d)
		}
	}
	for _, line := range []string{"--cluster *", "--cluster", "--cluster=", "--cluster --debug", "--cluster a --cluster b", "--cluster a b", "--max-items 5", "--launch-type EC2",
		"--cluster " + ecsARN + "cluster/*", "--cluster arn:aws:ecs:eu-central-1:111111111111:cluster/demo", "--cluster ../demo"} {
		if r, d := scope.Compile(strings.Fields("ecs service-status "+line), "session"); d.Effect == policy.Allow || r.Command != nil {
			t.Error(line, r)
		}
	}
}

func TestClusterLimit(t *testing.T) {
	pinned := scope
	pinned.Cluster = "demo"
	for _, line := range []string{
		"list-services --cluster demo", "list-services --cluster=" + ecsARN + "cluster/demo", "describe-clusters --clusters demo",
		"describe-services --services a --cluster demo", "describe-services --cluster demo --services a " + ecsARN + "service/demo/b",
		"describe-tasks --cluster demo --tasks " + ecsARN + "task/demo/123", "describe-task-sets --cluster demo --service a",
		"service-status --cluster demo", "list-clusters", "describe-task-definition --task-definition " + ecsARN + "task-definition/api:42",
		"list-task-definitions", "describe-capacity-providers", "list-daemons --cluster-arn " + ecsARN + "cluster/demo",
	} {
		if r, d := pinned.Compile(strings.Fields("ecs "+line), "session"); d.Effect != policy.Allow || r.Command == nil {
			t.Errorf("%s: %+v", line, d)
		}
	}
	for _, line := range []string{
		"list-services", "list-services --cluster other", "list-services --cluster=", `list-services --cluster ["demo","other"]`,
		"list-services --cluster " + ecsARN + "cluster/other", "list-services --cluster arn:aws:ecs:eu-central-1:111111111111:cluster/demo",
		"list-services --cluster arn:aws:ecs:us-east-1:000000000000:cluster/demo", "list-services --cluster demo --cluster other",
		"describe-clusters", "describe-clusters --clusters demo other", "describe-clusters --clusters demo,other", `describe-clusters --clusters ["demo","other"]`,
		"describe-services --services a", "describe-services --cluster demo --services " + ecsARN + "service/other/a",
		"describe-services --cluster demo --services a " + ecsARN + "service/demo/b," + ecsARN + "service/other/c",
		`describe-services --cluster demo --services ["` + ecsARN + `service/other/a"]`,
		"describe-services --cluster demo --services " + ecsARN + "service/demo-other/a", "describe-services --cluster demo --services " + ecsARN + "service/a",
		"describe-tasks --cluster demo --tasks arn:aws:ecs:eu-central-1:111111111111:task/demo/123",
		"describe-task-definition --task-definition arn:aws:ecs:eu-west-1:000000000000:task-definition/api:1",
		"describe-capacity-providers --cluster other", "list-daemons", "list-daemons --cluster-arn " + ecsARN + "cluster/other",
		"list-gateway-routes", "list-attributes --target-type container-instance", "service-status", "service-status --cluster other",
		"describe-service-deployments --service-deployment-arns " + ecsARN + "service-deployment/other/a/1", "list-tags-for-resource --resource-arn " + ecsARN + "cluster/other",
	} {
		if r, d := pinned.Compile(strings.Fields("ecs "+line), "session"); d.Effect == policy.Allow || r.Command != nil || r.Requested != nil || !d.Valid() {
			t.Errorf("%s: %+v", line, d)
		}
	}
	if _, d := pinned.Compile(strings.Fields("rds describe-db-snapshots"), "session"); d.Effect != policy.Allow {
		t.Error("limited another service", d)
	}
	pinned.Cluster = "default" // an omitted option means every cluster to some reads
	if _, d := pinned.Compile(strings.Fields("ecs list-gateway-routes"), "session"); d.Effect == policy.Allow {
		t.Error(d)
	}
	pinned.Cluster = ""
	for line, allowed := range map[string]bool{"list-clusters": true, "list-services --cluster demo": false, "list-services --cluster=": false, "describe-clusters": false,
		"describe-capacity-providers": true, "describe-capacity-providers --cluster demo": false, "service-status": false} {
		if _, d := pinned.Compile(strings.Fields("ecs "+line), "session"); (d.Effect == policy.Allow) != allowed {
			t.Errorf("%s: %+v", line, d)
		}
	}
}

func TestReviewedNames(t *testing.T) {
	if len(names) != 71 {
		t.Error("review the names that enter history and update the count", len(names))
	}
	for key, n := range names {
		c, words := commands.Lookup(strings.Fields(key))
		if c.Class != commands.Read || words != 2 || n.fields == "" {
			t.Error(key, c.Class)
		}
		for _, option := range strings.Fields(n.options) {
			if !slices.ContainsFunc(c.Options, func(o commands.Option) bool { return o.Name == option }) {
				t.Error(key, "has no option", option)
			}
		}
	}
	for line, want := range map[string][]policy.Resource{
		"ecs describe-services --cluster " + ecsARN + "cluster/demo --services api " + ecsARN + "service/demo/worker":                              {{Kind: "cluster", Name: "demo"}, {Kind: "services", Name: "api"}, {Kind: "services", Name: "worker"}},
		"ecs describe-task-definition --task-definition " + ecsARN + "task-definition/api:42":                                                      {{Kind: "task-definition", Name: "api:42"}},
		"rds describe-db-instances --db-instance-identifier=main --filters Name=hidden,Values=hidden":                                              {{Kind: "db-instance-identifier", Name: "main"}},
		"elbv2 describe-target-health --target-group-arn arn:aws:elasticloadbalancing:eu-central-1:000000000000:targetgroup/demo/0123456789abcdef": {{Kind: "target-group-arn", Name: "demo/0123456789abcdef"}},
		// Not a name, not reviewed or not from this account.
		"lambda get-function-configuration --function-name arn:aws:lambda:eu-central-1:111111111111:function:hidden": nil,
		`ecs describe-services --services ["hidden"]`:                                                                nil,
		"ecs describe-services --services hidden@example.com https://hidden ../hidden":                               nil,
		"rds describe-db-snapshots --db-snapshot-identifier hidden":                                                  nil,
		"logs describe-log-groups --log-group-name-prefix hidden":                                                    nil,
	} {
		if r, d := scope.Compile(strings.Fields(line), "session"); d.Effect != policy.Allow || !slices.Equal(r.Requested, want) {
			t.Errorf("%s: %+v %+v", line, r.Requested, d)
		}
	}
	for _, tc := range []struct{ key, raw, want string }{
		{"ecs describe-services", `{"services":[{"serviceName":"api","status":"hidden","events":"hidden"},{"serviceName":"api"}],"failures":[{"reason":"hidden"}]}`, "api"},
		{"ecs list-services", `{"serviceArns":["` + ecsARN + `service/demo/api","arn:aws:ecs:eu-central-1:111111111111:service/demo/foreign","arn:aws:sns:eu-central-1:000000000000:wrong","` + ecsARN + `task/demo/wrong"]}`, "demo/api"},
		{"sqs list-queues", `{"QueueUrls":["https://sqs.eu-central-1.amazonaws.com/000000000000/jobs","https://example.com/hidden"]}`, "jobs"},
		{"logs describe-log-groups", `{"logGroups":[{"logGroupName":"/aws/lambda/api","storedBytes":100},{"logGroupName":"control\nline"}]}`, "/aws/lambda/api"},
		{"lambda get-function-configuration", `{"FunctionName":"api","Description":"hidden","Environment":{"Variables":{"A":"hidden"}}}`, "api"},
		{"cloudwatch describe-alarms", `{"MetricAlarms":[{"AlarmName":"free text"},{"AlarmName":{"hidden":"hidden"}}]}`, ""},
		{"sts get-caller-identity", `{"Account":"000000000000","UserId":"hidden"}`, ""},
		{"rds describe-db-snapshots", `{"DBSnapshots":[{"DBSnapshotIdentifier":"hidden"}]}`, ""},
		{"ecs service-status", `{"cluster":"demo","services":[]}`, "demo"},
	} {
		var got []string
		for _, r := range scope.Returned(tc.key, []byte(tc.raw)) {
			got = append(got, r.Name)
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s %q", tc.key, got)
		}
	}
}

func TestMasked(t *testing.T) {
	r := Read{Masks: []string{"Outer.Hidden"}}
	out, err := r.Masked([]byte(`{"Outer":{"Hidden":"SYNTHETIC-hunter2","Id":12345678901234567890},"Url":"https://e.com/?a=1&b=2","NextToken":"abc"}`))
	want := `{"NextToken":"abc","Outer":{"Hidden":"[masked by Permit]","Id":12345678901234567890},"Url":"https://e.com/?a=1&b=2","_permitMasked":["Outer.Hidden"],"_permitTruncated":true}`
	if err != nil || string(out) != want {
		t.Error(string(out), err)
	}
	for raw, want := range map[string]string{
		" \n": "{}", `{"IsTruncated":false,"Marker":"","NextToken":null}`: `{"IsTruncated":false,"Marker":"","NextToken":null}`,
		`{"DistributionList":{"IsTruncated":true}}`: `{"DistributionList":{"IsTruncated":true},"_permitTruncated":true}`,
	} {
		if out, err := r.Masked([]byte(raw)); err != nil || string(out) != want {
			t.Error(string(out), err)
		}
	}
	for _, bad := range []string{"text", "[1]", "null", `"x"`} {
		if out, err := r.Masked([]byte(bad)); err == nil {
			t.Error(bad, string(out))
		}
	}
}
