// Package awscli runs the real AWS CLI with a person's login.
package awscli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/aws/mask"
	"github.com/glutamate-dev/permit/internal/bounded"
)

// CLI is one installed AWS CLI v2.
type CLI struct{ Path, Home string }

// Find takes the CLI only from places that Homebrew and the official
// installer use.
func Find(home string) (CLI, error) {
	for _, path := range []string{"/opt/homebrew/bin/aws", "/usr/local/bin/aws"} {
		if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 {
			return CLI{path, home}, nil
		}
	}
	return CLI{}, errors.New("the AWS CLI is not installed. Install it with brew install awscli")
}

// Failure is a call without an answer.
type Failure struct {
	// Unclear means that AWS may have acted on the request.
	Unclear bool
	// Options means that the CLI refused the options and sent nothing.
	Options bool
	// Text holds no message from AWS, because those can name the person.
	Text string
}

func (f *Failure) Error() string { return f.Text }

func (c CLI) environment(extra ...string) []string {
	// AWS records the app ID in CloudTrail.
	return append([]string{"HOME=" + c.Home, "PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", "LC_ALL=en_US.UTF-8",
		"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true", "AWS_CLI_AUTO_PROMPT=off", "AWS_EC2_METADATA_DISABLED=true", "AWS_PAGER=", "AWS_SDK_UA_APP_ID=permit"}, extra...)
}

// Read runs a command that changes nothing.
func (c CLI) Read(ctx context.Context, profile, region string, args []string) ([]byte, error) {
	return c.run(ctx, 40*time.Second, []string{"AWS_MAX_ATTEMPTS=3"}, login(profile, region, args))
}

// Change runs a command once. The CLI must not repeat it after a lost answer.
func (c CLI) Change(ctx context.Context, profile, region string, args []string) ([]byte, error) {
	return c.run(ctx, 2*time.Minute, []string{"AWS_MAX_ATTEMPTS=1"}, login(profile, region, args))
}

// Validate checks the options of a command without a login. The command goes to
// a closed port of this Mac, so correct options fail only on the connection.
func (c CLI) Validate(ctx context.Context, region string, args []string) error {
	c.Home = "/var/empty"
	_, err := c.run(ctx, 20*time.Second, []string{"AWS_MAX_ATTEMPTS=1"}, append([]string{"--region", region, "--endpoint-url", "http://127.0.0.1:1", "--no-sign-request", "--no-cli-pager"}, args...))
	var f *Failure
	if errors.As(err, &f) && f.Options {
		return err
	}
	return nil
}

func login(profile, region string, args []string) []string {
	return append([]string{"--profile", profile, "--region", region, "--output", "json", "--no-cli-pager", "--color", "off"}, args...)
}

var errorCode = regexp.MustCompile(`An error occurred \(([A-Za-z][A-Za-z0-9.]{1,63})\) when calling the [A-Za-z0-9]{1,128} operation`)

// These answers do not say whether AWS acted on the request.
var serverError = regexp.MustCompile(`(?i)(internal|unavailable|timeout|timedout|^5[0-9][0-9]$)`)

func (c CLI) run(ctx context.Context, limit time.Duration, env, args []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Path, args...)
	cmd.Dir = "/"
	cmd.Env = c.environment(env...)
	cmd.WaitDelay = time.Second
	var out, diagnostic bounded.Output
	cmd.Stdout, cmd.Stderr = &out, &diagnostic
	err := cmd.Run()
	if err == nil {
		return out.Buffer.Bytes(), nil
	}
	var exit *exec.ExitError
	if ctx.Err() != nil {
		return nil, &Failure{Unclear: true, Text: "The AWS CLI did not finish in time"}
	}
	if !errors.As(err, &exit) {
		return nil, &Failure{Unclear: true, Text: "The AWS CLI could not run or its answer was too large"}
	}
	text := diagnostic.Buffer.String()
	switch code := exit.ExitCode(); {
	case code == 252, strings.Contains(text, "invalid literal for int()"):
		return nil, &Failure{Options: true, Text: "The AWS CLI does not accept these options: " + shorten(text)}
	case code == 253:
		return nil, &Failure{Text: "The AWS login of this profile does not work. The person may have to sign in again"}
	case code == 254:
		if m := errorCode.FindStringSubmatch(text); m != nil {
			if serverError.MatchString(m[1]) {
				return nil, &Failure{Unclear: true, Text: "AWS answered with the error " + m[1]}
			}
			return nil, &Failure{Text: "AWS refused this with " + m[1] + hint(m[1])}
		}
	}
	if strings.Contains(text, "SSO") || strings.Contains(text, "Token has expired") || strings.Contains(text, "credentials") {
		return nil, &Failure{Text: "The AWS login of this profile expired or is missing. The person has to sign in again, for example with aws sso login"}
	}
	return nil, &Failure{Unclear: true, Text: "The AWS CLI failed without a clear answer"}
}

func hint(code string) string {
	if strings.Contains(code, "Denied") || strings.Contains(code, "Unauthorized") || strings.Contains(code, "NotAuthorized") {
		return ". The role of this profile lacks the permission, which Permit cannot grant"
	}
	return ". Check the names and options"
}

// shorten keeps the first message about the options, on one line and masked.
func shorten(text string) string {
	text, _, _ = strings.Cut(strings.TrimSpace(text), "\n\nusage:")
	text = strings.TrimPrefix(strings.TrimSpace(text), "aws: [ERROR]: ")
	text = strings.Join(strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsPrint(r) || r == ' ' }), " ")
	if runes := []rune(text); len(runes) > 600 {
		text = string(runes[:600]) + " ..."
	}
	return mask.String(text)
}

var roleName = regexp.MustCompile(`^[a-zA-Z0-9_+=,.@-]{1,64}$`)

// Identify asks AWS which account and role a profile leads to.
func (c CLI) Identify(ctx context.Context, name, region string) (aws.Profile, error) {
	data, err := c.Read(ctx, name, region, []string{"sts", "get-caller-identity"})
	if err != nil {
		return aws.Profile{}, err
	}
	unexpected := errors.New("AWS gave an unexpected answer about the identity of this profile")
	var id struct{ Account, Arn, UserId string }
	if json.Unmarshal(data, &id) != nil {
		return aws.Profile{}, unexpected
	}
	p := aws.Profile{Name: name, Account: id.Account, Region: region}
	if _, rest, ok := strings.Cut(id.Arn, ":assumed-role/"); ok {
		role, _, _ := strings.Cut(rest, "/")
		unique, _, _ := strings.Cut(id.UserId, ":")
		if p.RoleID, p.Role = unique, role; !aws.RoleIDPattern.MatchString(unique) || !roleName.MatchString(role) {
			return aws.Profile{}, unexpected
		}
	}
	if !p.Valid() {
		return aws.Profile{}, unexpected
	}
	return p, nil
}

// Profiles lists the names in the person's AWS configuration.
func (c CLI) Profiles(ctx context.Context) ([]string, error) {
	out, err := c.run(ctx, 10*time.Second, nil, []string{"configure", "list-profiles"})
	if err != nil {
		return nil, errors.New("cannot list the AWS profiles. Check the AWS CLI with aws configure list-profiles")
	}
	names := slices.DeleteFunc(strings.Fields(string(out)), func(name string) bool { return !commands.ValidProfile(name) })
	slices.Sort(names)
	return names, nil
}

// Region returns what the configuration sets for a profile, or nothing.
func (c CLI) Region(ctx context.Context, profile string) string {
	out, _ := c.run(ctx, 10*time.Second, nil, []string{"configure", "get", "region", "--profile", profile})
	return strings.TrimSpace(string(out))
}

// Verify stops if the profile no longer leads to what the person connected.
func (c CLI) Verify(ctx context.Context, p aws.Profile) error {
	now, err := c.Identify(ctx, p.Name, p.Region)
	if err != nil {
		return err
	}
	if now.Account != p.Account || now.RoleID != p.RoleID {
		return errors.New("The profile " + p.Name + " now leads to another account or role than the person connected. Ask for it again with: permit ask connect " + p.Name)
	}
	return nil
}

// Login is what a program needs that cannot read the profile itself.
type Login struct{ AccessKeyId, SecretAccessKey, SessionToken string }

func (c CLI) Export(ctx context.Context, profile string) (Login, error) {
	failed := errors.New("cannot get a login for OpenTofu from this profile. The person may have to sign in again")
	out, err := c.run(ctx, 20*time.Second, nil, []string{"configure", "export-credentials", "--profile", profile, "--format", "process"})
	var l Login
	if err != nil || json.Unmarshal(out, &l) != nil || l.AccessKeyId == "" || l.SecretAccessKey == "" {
		return Login{}, failed
	}
	return l, nil
}
