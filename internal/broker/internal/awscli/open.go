package awscli

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/broker/internal/hostexec"
	"github.com/glutamate-dev/permit/internal/session"
)

func TrustedCLI() (string, error) {
	cli := session.FindAWS(os.Getenv("HOME"))
	if !slices.Contains(session.AWSPaths, cli) {
		return "", errors.New("expected a trusted AWS CLI v2 at /opt/homebrew/bin/aws or /usr/local/bin/aws")
	}
	return cli, nil
}

// Only the setup UI may request profile names. Discard all CLI diagnostics.
func CliInfo(ctx context.Context, home, cli string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, cli, args...)
	cmd.Dir = home
	cmd.Env = hostexec.Env(home)
	cmd.WaitDelay = time.Second
	var out bounded.Output
	cmd.Stdout = &out
	if cmd.Run() != nil {
		return "", errors.New("could not read AWS CLI information")
	}
	return out.Buffer.String(), nil
}

func Profiles(ctx context.Context, home string) ([]string, error) {
	cli, err := TrustedCLI()
	if err != nil {
		return nil, err
	}
	data, err := CliInfo(ctx, home, cli, "configure", "list-profiles")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, name := range strings.Split(data, "\n") {
		name = strings.TrimSpace(name)
		if aws.ValidProfile(name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	if len(names) == 0 {
		return nil, errors.New("no supported profiles found. Configure AWS CLI outside Permit")
	}
	return slices.Compact(names), nil
}
