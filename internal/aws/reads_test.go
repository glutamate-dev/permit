package aws

import (
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/policy"
)

var wide = Scope{Profile: "test", Account: "000000000000", Region: "eu-central-1", Cluster: "*", Preset: AllReads}

func TestAllReads(t *testing.T) {
	for line, want := range map[string]string{
		"rds describe-db-snapshots":                                           "rds describe-db-snapshots --max-items=1000",
		"--region eu-central-1 iam list-roles --max-items 5":                  "iam list-roles --max-items=5",
		"ec2 describe-instances --max-results 5":                              "ec2 describe-instances --max-results=5",
		"ec2 describe-instances --starting-token abc --no-paginate":           "ec2 describe-instances --starting-token=abc --max-items=1000",
		"ecs describe-services --cluster any --services a b":                  "ecs describe-services --cluster=any --services a b",
		"s3api get-bucket-policy --bucket demo":                               "s3api get-bucket-policy --bucket=demo",
		"lambda get-function-configuration --function-name demo":              "lambda get-function-configuration --function-name=demo",
		"cloudwatch describe-alarms --alarm-names one two --no-cli-pager":     "cloudwatch describe-alarms --alarm-names one two --max-items=1000",
		"resourcegroupstaggingapi get-resources --tag-filters Key=a,Values=b": "resourcegroupstaggingapi get-resources --tag-filters Key=a,Values=b --max-items=1000",
	} {
		r, d := wide.Compile(strings.Fields(line), "session")
		if d.Effect != policy.Allow || d.ID != ReadsID || !r.Wide || strings.Join(r.Command, " ") != want || !d.Valid() || len(r.Requested) != 0 {
			t.Errorf("%s: %q %+v", line, r.Command, d)
		}
		narrow := wide
		narrow.Preset = Metadata
		if r, _ := narrow.Compile(strings.Fields(line), "session"); r.Wide {
			t.Errorf("%s is wide in a narrower preset", line)
		}
	}
	for line, code := range map[string]string{
		"rds modify-db-instance --db-instance-identifier hidden": "policy", "iam attach-role-policy --role-name hidden": "policy",
		"rds delete-db-instance": "policy", "ecs run-task": "policy", "secretsmanager get-secret-value --secret-id hidden": "policy",
		"ssm get-parameter --name hidden": "policy", "logs filter-log-events": "policy", "s3api get-object --bucket hidden": "policy",
		"s3 cp s3://hidden .": "policy", "configure list": "policy", "hidden hidden": "policy", "ecs hidden": "policy",
		"ecs wait services-stable --cluster hidden": "policy", "s3 ls": "policy",
		"rds describe-db-snapshots --endpoint-url https://hidden": "scope", "--profile hidden rds describe-db-snapshots": "policy",
		"rds describe-db-snapshots --profile hidden": "scope", "rds describe-db-snapshots --region us-east-1": "scope",
		"rds describe-db-snapshots --db-snap hidden": "usage", "iam list-roles --path-prefix file:///hidden": "usage",
	} {
		r, d := wide.Compile(strings.Fields(line), "session")
		if d.Code != code || r.Command != nil || strings.Contains(d.Reason+d.Action, "hidden") || !d.Valid() {
			t.Errorf("%s: %+v", line, d)
		}
	}
}

// Reads with a narrower rule of their own keep it.
func TestAllReadsKeepsLimits(t *testing.T) {
	if r, d := wide.Compile([]string{"sts", "get-caller-identity"}, "session"); r.Wide || d.Effect != policy.Allow {
		t.Error(d)
	}
	pinned := wide
	pinned.Cluster = "demo"
	for line, allowed := range map[string]bool{
		"ecs describe-services --cluster demo --services a":  true,
		"ecs describe-services --cluster other --services a": false,
		"ecs describe-services --services a":                 false,
		"ecs describe-task-sets --cluster demo --service a":  false, // no rule that checks the cluster
		"rds describe-db-snapshots":                          true,
	} {
		r, d := pinned.Compile(strings.Fields(line), "session")
		if (d.Effect == policy.Allow) != allowed || r.Wide && strings.HasPrefix(line, "ecs") {
			t.Errorf("%s: %+v", line, d)
		}
	}
	limited := wide
	limited.Deny = "aws.iam.list-roles,aws.rds.describe-db-snapshots"
	for line, allowed := range map[string]bool{"iam list-roles": false, "rds describe-db-snapshots": false, "rds describe-db-instances": true} {
		if _, d := limited.Compile(strings.Fields(line), "session"); (d.Effect == policy.Allow) != allowed || !allowed && d.Code != "scope" {
			t.Errorf("%s: %+v", line, d)
		}
	}
	for _, deny := range []string{"aws.rds.delete-db-instance", "aws.ssm.get-parameter", "aws.ecs.wait", "aws.hidden.hidden", "aws.rds", "aws."} {
		limited.Deny = deny
		if limited.ValidateLocal() == nil {
			t.Error("accepted exclusion", deny)
		}
	}
	// Without the wide rule only the reviewed reads remain.
	limited.Deny = ReadsID
	if r, d := limited.Compile([]string{"rds", "describe-db-snapshots"}, "session"); d.Effect != policy.Deny || r.Wide {
		t.Error(d)
	}
	if _, ok := limited.Rules("session").Lookup(ReadsID); ok {
		t.Error("rule still present")
	}
}

func TestPresetOrder(t *testing.T) {
	presets := []string{Diagnostics, Metadata, AllReads}
	for i, a := range presets {
		for j, b := range presets {
			s, approved := wide, wide
			s.Preset, approved.Preset = a, b
			if s.Within(approved) != (i <= j) {
				t.Error(a, "within", b)
			}
		}
	}
	excluded := wide
	excluded.Deny = ReadsID
	if wide.Within(excluded) || !excluded.Within(wide) {
		t.Error("exclusion ignored")
	}
	s := wide
	s.Preset = Diagnostics
	if next, added := s.Including(ReadsID); next.Preset != AllReads || !slices.Equal(added, []string{ReadsID}) {
		t.Error(next, added)
	}
	s.Preset = AllReads
	if next, _ := s.Including("aws.iam.list-roles"); next.Preset != AllReads {
		t.Error("narrowed", next)
	}
	if rules := wide.Rules("session"); !rules.Valid() {
		t.Error("invalid snapshot")
	}
}

func TestMasked(t *testing.T) {
	r := Read{Masks: []string{"Outer.Hidden"}}
	out, err := r.Masked([]byte(`{"Outer":{"Hidden":"SYNTHETIC-hunter2","Id":12345678901234567890},"Url":"https://e.com/?a=1&b=2","NextToken":"abc"}`))
	want := `{"NextToken":"abc","Outer":{"Hidden":"[masked by Permit]","Id":12345678901234567890},"Url":"https://e.com/?a=1&b=2","_permitMasked":["Outer.Hidden"],"_permitTruncated":true}`
	if err != nil || string(out) != want {
		t.Error(string(out), err)
	}
	if out, err := r.Masked([]byte(" \n")); err != nil || string(out) != "{}" {
		t.Error(string(out), err)
	}
	for _, bad := range []string{"text", "[1]", "null", `"x"`} {
		if out, err := r.Masked([]byte(bad)); err == nil {
			t.Error(bad, string(out))
		}
	}
}
