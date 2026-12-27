package aws_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestCatalog(t *testing.T) {
	reads := testfixture.Scope.Reads()
	delete(reads, aws.SummaryKey)
	if len(reads) != 72 {
		t.Fatal("review operations and update expected count")
	}
	for key, op := range reads {
		t.Run(key, func(t *testing.T) {
			args := strings.Fields(key)
			for _, spec := range op.Options {
				k := spec.Name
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
			cmd, err := testfixture.Scope.Command(args)
			if err != nil || !slices.Equal(args, cmd) {
				t.Fatalf("%v: %v", cmd, err)
			}
			if len(op.Fields) == 0 {
				t.Fatal("empty projection")
			}
			e := access.Explain((access.Grants{AWS: &testfixture.Scope}).Compile(append([]string{"aws"}, args...), "checkout"))
			if e.Effect != "allow" || e.Action != key || !slices.Equal(e.Actions, []string{op.IAM}) || !slices.Equal(e.Fields, op.Fields) {
				t.Fatal("preview differs from the catalog", e)
			}
			for _, extra := range []string{"--profile alt", "--endpoint-url bad", "--query value", "--cli-input-json file:///path", "--output text", "--debug", "--region us-east-1", "--no-sign-request", "--ca-bundle evil", "--no-verify-ssl", "--generate-cli-skeleton output"} {
				if _, err = testfixture.Scope.Command(append(slices.Clone(args), strings.Fields(extra)...)); err == nil {
					t.Errorf("accepted %s", extra)
				}
			}
		})
	}
}
