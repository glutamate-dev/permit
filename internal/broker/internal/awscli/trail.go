package awscli

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/broker/internal/hostexec"
)

// Changes returns one batch of recorded changes, newest first, for one
// operation or for all when it is empty. CloudTrail filters by one attribute. The response holds
// complete CloudTrail records, so callers must reduce it at once.
func Changes(ctx context.Context, home, cli string, s aws.Scope, since, until time.Time, operation, token string) ([]byte, error) {
	c, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	filter := "AttributeKey=ReadOnly,AttributeValue=false"
	if operation != "" {
		filter = "AttributeKey=EventName,AttributeValue=" + operation
	}
	args := []string{"--profile", s.Profile, "--region", s.Region, "--no-cli-pager", "--output", "json", "--color", "off",
		"cloudtrail", "lookup-events", "--lookup-attributes", filter,
		"--start-time", since.UTC().Format(time.RFC3339), "--end-time", until.UTC().Format(time.RFC3339),
		"--page-size", "50", "--max-items", "100"}
	if token != "" {
		args = append(args, "--starting-token", token)
	}
	cmd := exec.CommandContext(c, cli, args...)
	cmd.Dir = home
	// CloudTrail allows two lookups per second. Let the CLI slow itself down.
	cmd.Env = append(hostexec.Env(home), "AWS_RETRY_MODE=adaptive", "AWS_MAX_ATTEMPTS=8")
	cmd.WaitDelay = time.Second
	var out, diagnostic bounded.Output
	cmd.Stdout, cmd.Stderr = &out, &diagnostic
	if err := cmd.Run(); err != nil {
		return nil, lookupProblem(ctx, diagnostic.Buffer.String())
	}
	return out.Buffer.Bytes(), nil
}

// Report a known cause in Permit's own words. AWS messages name roles and
// accounts, so they never leave this function.
func lookupProblem(ctx context.Context, diagnostic string) error {
	if ctx.Err() != nil {
		return errors.New("stopped before the end")
	}
	_, rest, _ := strings.Cut(diagnostic, "An error occurred (")
	code, _, _ := strings.Cut(rest, ")")
	switch code {
	case "AccessDenied", "AccessDeniedException", "UnauthorizedOperation":
		return errors.New("this login may not call cloudtrail:LookupEvents")
	case "ThrottlingException", "Throttling", "TooManyRequestsException":
		return errors.New("CloudTrail kept limiting the request rate. Try again later")
	case "UnrecognizedClientException", "InvalidClientTokenId", "AuthFailure", "OptInRequired":
		return errors.New("this login does not work in the region. It may be switched off for the account")
	case "ExpiredToken", "ExpiredTokenException":
		return errors.New("the login expired. Sign in again outside Permit")
	}
	return errors.New("the CloudTrail lookup failed. Check the login, network and region")
}
