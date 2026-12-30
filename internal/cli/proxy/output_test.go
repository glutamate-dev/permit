package proxy

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func masked(t *testing.T, key, raw string) []byte {
	t.Helper()
	r, _ := aws.Scope{Profile: "test", Account: "000000000000", Region: "eu-central-1", Cluster: "*"}.Compile(strings.Fields(key), "session")
	data, err := r.Masked([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestLocalQueryAfterMasking(t *testing.T) {
	response := masked(t, "lambda list-functions", `{"Functions":[{"FunctionName":"api","Environment":{"Variables":{"TOKEN":"private"}},"Timeout":3}],"NextMarker":"more"}`)
	for _, test := range []struct {
		options []string
		want    string
	}{
		{[]string{"--query", "Functions[0].Environment.Variables.TOKEN"}, "\"[masked by Permit]\"\n"},
		{[]string{"--output=text", "--query=Functions[].[FunctionName,Timeout]"}, "api\t3\n"},
		{[]string{"--query", "Functions[?Timeout > `1`].FunctionName", "--output", "text"}, "api\n"},
		{[]string{"--query", "Functions[0].FunctionName", "--output", "json"}, "\"api\"\n"},
	} {
		args := []string{"lambda", "list-functions"}
		cmd, p, err := ParseOutput(append(slices.Clone(args), test.options...))
		if err != nil || !slices.Equal(cmd, args) {
			t.Fatal(cmd, err)
		}
		var out, warn bytes.Buffer
		if err = p.Print(response, &out, &warn); err != nil || out.String() != test.want || !strings.Contains(warn.String(), "_permitTruncated") || !strings.Contains(warn.String(), "_permitMasked") || strings.Contains(warn.String(), "private") {
			t.Fatal(err, out.String(), warn.String())
		}
	}
}

func TestRefuseInvalidOutputOptions(t *testing.T) {
	for _, extra := range []string{"--query", "--query=", "--query [", "--query @ --query @", "--output text --output=json", "--output yaml", "--query --debug", "--query file:///tmp/data"} {
		if _, _, err := ParseOutput(strings.Fields("ec2 describe-instances " + extra)); err == nil {
			t.Fatal(extra)
		}
	}
	for _, line := range []string{
		"ecs update-service --query @ --output text", "sts assume-role --output json", "ec2 describe-instances --query @ --profile alt", "--output text eks list-clusters --endpoint-url bad",
	} {
		cmd, _, err := ParseOutput(strings.Fields(line))
		if err != nil {
			t.Fatal(err)
		}
		if _, d := testfixture.Scope.Compile(cmd, "session"); d.ErrorValue() == nil {
			t.Fatal(cmd)
		}
	}
}
