package main

import (
	"errors"
	"os/exec"
	"strings"
)

// CLI exit codes alone cannot distinguish rejection from a lost reply. Only
// recognize explicit API denials, with no success output or other diagnostics.
// Keep stderr local, even on failure. Unfamiliar messages fail to manual review.
func rejectedWrite(err error, stdout, stderr *limitedOutput, ecs bool) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) || stdout.buf.Len() != 0 || stderr.buf.Len() > 8192 {
		return false
	}
	line := strings.TrimSpace(stderr.buf.String())
	if strings.ContainsAny(line, "\r\n") {
		return false
	}
	if ecs {
		if exit.ExitCode() != 254 {
			return false
		}
		line = strings.TrimPrefix(line, "aws: [ERROR]: ")
		code, rest, ok := strings.Cut(strings.TrimPrefix(line, "An error occurred ("), ") when calling the UpdateService operation")
		rest = strings.TrimPrefix(rest, " (reached max retries: 0)")
		if !strings.HasPrefix(line, "An error occurred (") || !ok || !strings.HasPrefix(rest, ": ") {
			return false
		}
		switch code {
		case "AccessDenied", "AccessDeniedException", "ClientException", "ClusterNotFoundException",
			"InvalidParameterException", "NamespaceNotFoundException", "PlatformTaskDefinitionIncompatibilityException",
			"PlatformUnknownException", "ServiceNotActiveException", "ServiceNotFoundException", "UnsupportedFeatureException":
			return true
		}
		return false
	}
	if exit.ExitCode() != 1 {
		return false
	}
	for _, reason := range []string{"Forbidden", "Conflict", "BadRequest", "NotFound", "Invalid", "MethodNotAllowed"} {
		if strings.HasPrefix(line, "Error from server ("+reason+"): ") {
			return true
		}
	}
	return false
}
