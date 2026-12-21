package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

func TestLocalQueryAfterProjection(t *testing.T) {
	raw := []byte(`{"Functions":[{"FunctionName":"api","Environment":{"Variables":{"TOKEN":"private"}},"Timeout":3}],"NextMarker":"private"}`)
	projected, err := operations["lambda list-functions"].project(raw)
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
		cmd, p, err := parseOutput(append(slices.Clone(args), test.options...))
		if err != nil || !slices.Equal(cmd, args) {
			t.Fatal(cmd, err)
		}
		var out, warn bytes.Buffer
		if err = p.print(projected, &out, &warn); err != nil || out.String() != test.want || !strings.Contains(warn.String(), "_permitTruncated") || strings.Contains(warn.String(), "private") {
			t.Fatal(err, out.String(), warn.String())
		}
	}
}

func TestWarnAboutOmittedValues(t *testing.T) {
	projected, err := operations["cloudwatch describe-alarms"].project([]byte(`{"MetricAlarms":[{"AlarmName":"private name","StateValue":"ALARM"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, options := range []string{"--query MetricAlarms[].StateValue", "--output text", ""} {
		_, p, err := parseOutput(strings.Fields("cloudwatch describe-alarms " + options))
		if err != nil {
			t.Fatal(err)
		}
		var out, warn bytes.Buffer
		if err = p.print(projected, &out, &warn); err != nil || strings.Contains(out.String()+warn.String(), "private") {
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
		if _, _, err := parseOutput(strings.Fields("ec2 describe-instances " + extra)); err == nil {
			t.Fatal(extra)
		}
	}
	for _, line := range []string{
		"ecs update-service --query @ --output text", "sts assume-role --output json", "ec2 describe-instances --query @ --profile alt", "--output text eks list-clusters --endpoint-url bad",
	} {
		cmd, _, err := parseOutput(strings.Fields(line))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = testScope.authorize(cmd); err == nil {
			t.Fatal(cmd)
		}
	}
}
