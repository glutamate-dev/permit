package broker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/policy"
)

func openAWS(ctx context.Context, home string, s aws.Scope) (AWS, error) {
	if err := s.ValidateLocal(); err != nil {
		return AWS{}, err
	}
	cli, err := awscli.TrustedCLI()
	if err != nil {
		return AWS{}, err
	}
	version, err := awscli.CliInfo(ctx, home, cli, "--version")
	if err != nil || !strings.HasPrefix(version, "aws-cli/2.") {
		return AWS{}, errors.New("could not verify AWS CLI v2")
	}
	return NewAWS(s, awscli.HostCLI(s, ctx, home, cli)), nil
}

// PrepareRead lets the console show a local denial immediately. The
// compiled command stays in the closure and every attempt uses the same
// durable broker path as a read issued from an agent or the CLI.
func PrepareRead(home string, s aws.Scope, args []string, j *audit.Journal) (policy.Decision, func(context.Context) ([]byte, error)) {
	grants := access.Grants{AWS: &s}
	r := grants.Compile(append([]string{"aws"}, args...), "checkout")
	return r.Decision, func(ctx context.Context) ([]byte, error) {
		c := &clients{ctx: ctx, home: home}
		return call{binding: binding{ctx: ctx, clients: c}, Request: r, grants: grants}.run(j)
	}
}

func Inspect(ctx context.Context, home string, s aws.Scope, args []string, j *audit.Journal) ([]byte, error) {
	_, run := PrepareRead(home, s, args, j)
	return run(ctx)
}

func Doctor(w io.Writer, home string, s aws.Scope) error {
	for _, name := range []string{"codex", "claude", "/usr/bin/sandbox-exec", "/bin/zsh"} {
		state := "found"
		if _, err := exec.LookPath(name); err != nil {
			state = "missing"
		}
		fmt.Fprintf(w, "  %-23s %s\n", name, state)
	}
	fmt.Fprintf(w, "  LIVE  %s · …%s · %s · ECS %s · %s\n", s.Profile, s.Account[8:], s.Region, aws.ClusterLabel(s.Cluster), s.PinLabel())

	for _, line := range []string{"iam create-user", "secretsmanager get-secret-value", "s3api get-object", "ec2 describe-instances --profile other"} {
		if _, err := s.Command(strings.Fields(line)); !errors.Is(err, policy.ErrDenied) {
			return errors.New("broker denial self-test failed")
		}
	}
	fmt.Fprintln(w, "  PASS  write, secret, object and profile override denied locally")
	if _, err := VerifyIdentity(context.Background(), home, s); err != nil {
		return err
	}
	fmt.Fprintln(w, "  PASS  account matched · IAM permissions and agent isolation unverified")
	return nil
}

func Profiles(ctx context.Context, home string) ([]string, error) { return awscli.Profiles(ctx, home) }
func VerifyIdentity(ctx context.Context, home string, s aws.Scope) (aws.Role, error) {
	b, err := openAWS(ctx, home, s)
	if err != nil {
		return aws.Role{}, err
	}
	return b.verifyIdentity()
}

// SaveGrant runs the same checks as the save command of each provider.
func SaveGrant(kind, home, cwd, name string, args []string, w io.Writer) error {
	args = append([]string{"save", name}, args...)
	switch kind {
	case "kubectl":
		return KubeHost(home, cwd, args, w)
	case "git":
		return GitHost(home, cwd, args, w)
	case "mysql", "redshift":
		return DatabaseHost(database.Kind(kind), home, cwd, args, w)
	}
	return policy.ErrGrant
}
