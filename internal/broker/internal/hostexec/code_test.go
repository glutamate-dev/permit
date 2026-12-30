package hostexec

import (
	"testing"

	"github.com/glutamate-dev/permit/internal/bounded"
)

func TestErrorCode(t *testing.T) {
	for text, want := range map[string]string{
		"\naws: [ERROR]: An error occurred (AccessDenied) when calling the ListRoles operation: User: arn:aws:iam::000000000000:user/x is not authorized": "AccessDenied",
		"An error occurred (InvalidParameter.Value) when calling the DescribeX operation: secret":                                                         "InvalidParameter.Value",
		"An error occurred (a secret value) when calling the ListRoles operation":                                                                         "",
		"Unable to locate credentials": "", "": "",
	} {
		var out bounded.Output
		out.Buffer.WriteString(text)
		if got := ErrorCode(&out); got != want {
			t.Errorf("%q: %q", text, got)
		}
	}
}
