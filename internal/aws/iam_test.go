package aws

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestPolicyTemplate(t *testing.T) {
	var buf bytes.Buffer
	if testScope.WritePolicy(&buf, "*") == nil || buf.Len() > 0 {
		t.Fatal("accepted wildcard region")
	}
	if err := testScope.WritePolicy(&buf, testScope.Region); err != nil {
		t.Fatal(err)
	}
	var policy struct {
		Statement []struct {
			Action    []string
			Condition map[string]map[string]string
			Effect    string
		}
	}
	if err := json.Unmarshal(buf.Bytes(), &policy); err != nil || len(policy.Statement) != 2 {
		t.Fatal(err)
	}
	if policy.Statement[0].Condition["StringEquals"]["aws:RequestedRegion"] != testScope.Region || policy.Statement[1].Condition != nil {
		t.Fatal(policy)
	}
	seen := map[string]bool{}
	for _, st := range policy.Statement {
		if st.Effect != "Allow" {
			t.Fatal(st)
		}
		for _, action := range st.Action {
			_, name, _ := strings.Cut(action, ":")
			if seen[action] || strings.Contains(action, "*") || !(strings.HasPrefix(name, "List") || strings.HasPrefix(name, "Describe") || action == "lambda:GetFunctionConfiguration") {
				t.Fatal(action)
			}
			seen[action] = true
		}
	}
	for k, op := range operations {
		if k != "sts get-caller-identity" && !seen[op.IAM] {
			t.Fatal(k)
		}
	}
	if len(seen) != 70 || !seen["s3:ListAllMyBuckets"] || !seen["elasticfilesystem:DescribeFileSystems"] {
		t.Fatal(seen)
	}
}
