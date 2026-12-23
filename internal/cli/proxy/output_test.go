package proxy

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestLocalQueryAfterProjection(t *testing.T) {
	raw := []byte(`{"Functions":[{"FunctionName":"api","Environment":{"Variables":{"TOKEN":"private"}},"Timeout":3}],"NextMarker":"private"}`)
	projected, err := aws.Scope{Preset: aws.Metadata}.Reads()["lambda list-functions"].Project(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		options []string
		want    string
	}{
		{[]string{"--query", "Functions[0].Environment.Variables.TOKEN"}, "null\n"},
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
		if err = p.Print(projected, &out, &warn); err != nil || out.String() != test.want || !strings.Contains(warn.String(), "_permitTruncated") || strings.Contains(warn.String(), "private") {
			t.Fatal(err, out.String(), warn.String())
		}
	}
}

func TestWarnAboutOmittedValues(t *testing.T) {
	projected, err := aws.Scope{Preset: aws.Metadata}.Reads()["cloudwatch describe-alarms"].Project([]byte(`{"MetricAlarms":[{"AlarmName":"private name","StateValue":"ALARM"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, options := range []string{"--query MetricAlarms[].StateValue", "--output text", ""} {
		_, p, err := ParseOutput(strings.Fields("cloudwatch describe-alarms " + options))
		if err != nil {
			t.Fatal(err)
		}
		var out, warn bytes.Buffer
		if err = p.Print(projected, &out, &warn); err != nil || strings.Contains(out.String()+warn.String(), "private") {
			t.Fatal(err, out.String(), warn.String())
		}
		// Plain JSON carries the marker itself.
		where := warn.String()
		if options == "" {
			where = out.String()
		}
		if !strings.Contains(where, "_permitOmitted") || !strings.Contains(where, "MetricAlarms.AlarmName") {
			t.Fatal(options, where)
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
		if _, err = testfixture.Scope.Command(cmd); err == nil {
			t.Fatal(cmd)
		}
	}
}
