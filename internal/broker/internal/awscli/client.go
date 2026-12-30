package awscli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/broker/internal/hostexec"
	"github.com/glutamate-dev/permit/internal/changes"
)

var roleNamePattern = regexp.MustCompile(`^[a-zA-Z0-9_+=,.@-]{1,64}$`)

var ErrRoleChanged = errors.New("Permit stopped: unexpected AWS role. Check the profile outside Permit")

// Keep the role session name and the full ARN on the host. A role ID
// survives session refresh, but changes when a role is deleted and recreated.
func (b Client) VerifyIdentity() (aws.Role, error) {
	if err := b.ValidateLocal(); err != nil {
		return aws.Role{}, err
	}
	data, err := b.Call("sts", "get-caller-identity")
	if err != nil {
		return aws.Role{}, err
	}
	var id Identity
	if json.Unmarshal(data, &id) != nil || id.Account != b.Account {
		return aws.Role{}, errors.New("Permit stopped: unexpected AWS account or invalid STS response")
	}
	var role aws.Role
	if resource, ok := strings.CutPrefix(id.Arn, "arn:aws:sts::"+b.Account+":assumed-role/"); ok {
		name, session, _ := strings.Cut(resource, "/")
		unique, suffix, _ := strings.Cut(id.UserId, ":")
		if !aws.RoleIDPattern.MatchString(unique) || !roleNamePattern.MatchString(name) || session == "" || suffix != session {
			return role, errors.New("Permit stopped: invalid assumed-role response")
		}
		role = aws.Role{ID: unique, Name: name}
	}
	if b.RoleID != "" && b.RoleID != role.ID {
		return aws.Role{}, ErrRoleChanged
	}
	return role, nil
}

func HostCLI(s aws.Scope, ctx context.Context, home, cli string) Reader {
	return func(args ...string) ([]byte, error) {
		c, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		fixed := []string{"--profile", s.Profile, "--region", s.Region, "--no-cli-pager", "--no-paginate", "--output", "json", "--color", "off"}
		paged := slices.ContainsFunc(args, func(arg string) bool {
			return arg == "--max-items" || strings.HasPrefix(arg, "--max-items=")
		})
		if args[0] == "ecs" && args[1] == "list-services" && !slices.ContainsFunc(args, manualPage) {
			// ECS defaults to ten names a page.
			args = append(slices.Clone(args), "--page-size", "100")
			if !paged {
				args = append(args, "--max-items", "100")
				paged = true
			}
		}
		if paged {
			// Only bounded counts. The time and size limits apply as well.
			fixed = slices.DeleteFunc(fixed, func(arg string) bool { return arg == "--no-paginate" })
		}
		cmd := exec.CommandContext(c, cli, append(fixed, args...)...)
		cmd.Dir = home
		cmd.Env = hostexec.Env(home)
		var diagnostic bounded.Output
		write := args[0] == "ecs" && args[1] == "update-service"
		if write {
			// A lost response to a forced deployment must never cause a retry.
			cmd.Env = append(cmd.Env, "AWS_MAX_ATTEMPTS=1")
		}
		cmd.Stderr = &diagnostic
		var out bounded.Output
		cmd.Stdout = &out
		cmd.WaitDelay = time.Second
		if err := cmd.Run(); err != nil {
			if write && c.Err() == nil && hostexec.RejectedWrite(err, &out, &diagnostic) {
				return nil, changes.ErrWriteRejected
			}
			if code := hostexec.ErrorCode(&diagnostic); code != "" && c.Err() == nil {
				return nil, fmt.Errorf("AWS %s %s failed with %s. Check the options and the role's permissions", args[0], args[1], code)
			}
			return nil, fmt.Errorf("AWS %s %s failed. Check host login, permissions, timeout or response size", args[0], args[1])
		}
		return out.Buffer.Bytes(), nil
	}
}

// manualPage finds an option with which the caller chose the pages.
func manualPage(arg string) bool {
	name, _, _ := strings.Cut(arg, "=")
	return name == "--page-size" || name == "--max-results" || name == "--next-token"
}

type Identity struct{ Account, Arn, UserId string }

type Reader func(...string) ([]byte, error)

type Client struct {
	aws.Scope
	Call Reader
}

// Temporary is a login that expires by itself.
type Temporary struct {
	AccessKeyId, SecretAccessKey, SessionToken string
	Expiration                                 time.Time
}

// ExportLogin asks the AWS CLI for the profile's current login, for a program
// that cannot read the profile itself.
func ExportLogin(ctx context.Context, home, cli, profile string) (Temporary, error) {
	failed := errors.New("cannot get a login for OpenTofu. Sign in to AWS again or check the profile")
	out, err := CliInfo(ctx, home, cli, "configure", "export-credentials", "--profile", profile, "--format", "process")
	if err != nil {
		return Temporary{}, failed
	}
	var login struct {
		Version int
		Temporary
	}
	if json.Unmarshal([]byte(out), &login) != nil || login.Version != 1 || login.AccessKeyId == "" || login.SecretAccessKey == "" {
		return Temporary{}, failed
	}
	return login.Temporary, nil
}
