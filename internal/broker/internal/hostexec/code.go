package hostexec

import (
	"regexp"

	"github.com/glutamate-dev/permit/internal/bounded"
)

var errorCode = regexp.MustCompile(`An error occurred \(([A-Za-z][A-Za-z0-9.]{1,63})\) when calling the [A-Za-z0-9]{1,128} operation`)

// ErrorCode returns the short name of an AWS error, such as AccessDenied. The
// message behind it can repeat arguments and account details, so it stays here.
func ErrorCode(stderr *bounded.Output) string {
	if m := errorCode.FindSubmatch(stderr.Buffer.Bytes()); m != nil {
		return string(m[1])
	}
	return ""
}
