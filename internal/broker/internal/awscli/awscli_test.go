package awscli

import (
	"strings"
	"testing"
)

func TestServiceErrors(t *testing.T) {
	const prefix = "aws: [ERROR]: An error occurred (ValidationError) when calling the DeleteTargetGroup operation: "
	detail := "invalid name blue; User: arn:aws:sts::123456789012:assumed-role/Team/private-session is not authorized. password=secret-pass mail@example.org " +
		"Authorization: Bearer abcdef123456 AKIAIOSFODNN7EXAMPLE token=xyz password='two words' SecretAccessKey=longer-example \x1b[2J\u202e\nprivate second line"
	f := serviceFailure(prefix + detail)
	if f == nil || f.Unclear || f.Code != "ValidationError" || f.Operation != "DeleteTargetGroup" || !strings.Contains(f.Text, "invalid name blue") {
		t.Fatal(f)
	}
	for _, s := range []string{"private-session", "mail@", "secret-pass", "abcdef123456", "AKIA", "xyz", "two words", "longer-example", "\x1b", "\u202e", "second line"} {
		if strings.Contains(f.Text, s) {
			t.Errorf("leaked %q in %s", s, f.Text)
		}
	}
	if long := serviceFailure(prefix + strings.Repeat("x", 700)); long == nil || len(long.Text) > 680 {
		t.Error(long)
	}
	for _, code := range []string{"InternalFailure", "ServiceUnavailableException", "RequestTimeout", "504"} {
		f := serviceFailure(strings.Replace(prefix, "ValidationError", code, 1) + "ResourceInUse")
		if f == nil || !f.Unclear {
			t.Error(code, f)
		}
	}
	for _, bad := range []string{"timeout", "lost: " + prefix, "An error occurred (ResourceInUse)", "other error\n" + prefix} {
		if serviceFailure(bad) != nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
