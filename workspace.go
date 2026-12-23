package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/term"
)

const consoleUsage = `Permit  ·  Scoped reads and approved changes for coding agents

  permit                       Open the console in a terminal
  permit console               Browse reads, launch agents and review activity
  permit setup                 Reuse a saved AWS scope or configure a new one
  permit setup --scan [--json] Preview profiles from ~/.aws/config offline
  permit changes help          Propose and review Kubernetes and ECS changes
  permit kubectl help          Inspect workloads and opt into bounded pod logs
  permit git help              Push approved branches with commits signed on the host
  permit mysql help            Delegate SELECTs on RDS or Aurora MySQL
  permit redshift help         Delegate bounded analytics on a provisioned cluster
  permit doctor                Check tools, scope, identity and denial rules
  permit status [--since 24h] [--events] [--json]
                               Summarize recent local broker sessions
  permit inspect SERVICE OPERATION [OPTIONS]
                               Run one filtered read and print JSON
  permit explain [--json] aws SERVICE OPERATION [OPTIONS]
                               Preview an AWS policy decision offline
  permit policy --region NAME  Print an IAM policy template for review
  permit codex|claude|sh       Set up if needed and launch in a terminal
  permit local codex|claude|sh [task]
  permit shell-init --local
                               Print Bash/Zsh functions for native sessions

Native sessions require macOS. Reads need a trusted kubectl context or AWS CLI v2 profile.
Only requests sent to Permit are mediated. Restrict host permissions independently.
`

var errNoSettings = errors.New("no AWS scope for this directory. Run permit setup")

func interactive() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) && os.Getenv("TERM") != "dumb"
}

func localPaths() (string, string, error) {
	if clientDir() != "" {
		return "", "", errors.New("already inside a Permit session. Use aws help")
	}
	if runtime.GOOS != "darwin" {
		return "", "", errors.New("native sessions currently require macOS")
	}
	u, err := user.Current()
	if err != nil || !filepath.IsAbs(u.HomeDir) || u.HomeDir != os.Getenv("HOME") {
		return "", "", errors.New("expected the current user's home directory")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", "", err
	}
	cwd, err = filepath.EvalSymlinks(cwd)
	return u.HomeDir, cwd, err
}

// Wildcards are a local option only. Never pass one to the AWS CLI.
func (s scope) validateLocal() error {
	if s.Service != "" || len(s.Profile) > 255 || len(s.Region) > 64 {
		return errors.New("invalid local scope")
	}
	if s.RoleID != "" && !roleIDPattern.MatchString(s.RoleID) {
		return errors.New("invalid assumed-role ID")
	}
	s.RoleID = ""
	if s.Cluster == "*" {
		s.Cluster = ""
	}
	return s.validate()
}

func (s scope) pinLabel() string {
	if s.RoleID != "" {
		return "role …" + s.RoleID[len(s.RoleID)-4:]
	}
	return "account only"
}

func clusterLabel(cluster string) string {
	switch cluster {
	case "":
		return "listing only"
	case "*":
		return "all clusters"
	default:
		return cluster
	}
}

// Keep the stored representation stable. Older checkouts use an empty
// cluster for listing only. Only new operator input defaults to all.
func localCluster(input string) string {
	switch input {
	case "":
		return "*"
	case "-":
		return ""
	default:
		return input
	}
}

func clusterInput(cluster string) string {
	switch cluster {
	case "":
		return "-"
	case "*":
		return ""
	default:
		return cluster
	}
}

func hostEnv(home string) []string {
	return []string{"HOME=" + home, "PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
		"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true", "AWS_CLI_AUTO_PROMPT=off", "AWS_EC2_METADATA_DISABLED=true", "AWS_MAX_ATTEMPTS=2", "AWS_PAGER=", "LC_ALL=en_US.UTF-8"}
}

var trustedAWSPaths = []string{"/opt/homebrew/bin/aws", "/usr/local/bin/aws"}

func trustedCLI() (string, error) {
	cli, err := exec.LookPath("aws")
	if err != nil || !slices.Contains(trustedAWSPaths, cli) {
		return "", errors.New("expected a trusted AWS CLI v2 at /opt/homebrew/bin/aws or /usr/local/bin/aws")
	}
	return cli, nil
}

// Only the setup UI may request profile names. Discard all CLI diagnostics.
func cliInfo(ctx context.Context, home, cli string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, cli, args...)
	cmd.Dir = home
	cmd.Env = hostEnv(home)
	cmd.WaitDelay = time.Second
	var out limitedOutput
	cmd.Stdout = &out
	if cmd.Run() != nil {
		return "", errors.New("could not read AWS CLI information")
	}
	return out.buf.String(), nil
}

func profiles(ctx context.Context, home string) ([]string, error) {
	cli, err := trustedCLI()
	if err != nil {
		return nil, err
	}
	data, err := cliInfo(ctx, home, cli, "configure", "list-profiles")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, name := range strings.Split(data, "\n") {
		name = strings.TrimSpace(name)
		if validProfile(name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	if len(names) == 0 {
		return nil, errors.New("no supported profiles found. Configure AWS CLI outside Permit")
	}
	return slices.Compact(names), nil
}

func openBroker(ctx context.Context, home string, s scope) (broker, error) {
	if err := s.validateLocal(); err != nil {
		return broker{}, err
	}
	cli, err := trustedCLI()
	if err != nil {
		return broker{}, err
	}
	version, err := cliInfo(ctx, home, cli, "--version")
	if err != nil || !strings.HasPrefix(version, "aws-cli/2.") {
		return broker{}, errors.New("could not verify AWS CLI v2")
	}
	return broker{s, s.hostCLI(ctx, home, cli)}, nil
}

func inspect(ctx context.Context, home string, s scope, args []string, j *journal) ([]byte, error) {
	// Reject invalid input before invoking even the version probe.
	cmd, err := s.command(args)
	if recordErr := j.decision(args, err); recordErr != nil {
		return nil, recordErr
	}
	if err != nil {
		return nil, err
	}
	b, err := openBroker(ctx, home, s)
	if err != nil {
		return j.outcome(nil, err)
	}
	return j.outcome(b.runApproved(cmd))
}

func doctor(w io.Writer, home string, s scope) error {
	for _, name := range []string{"codex", "claude", "/usr/bin/sandbox-exec", "/bin/zsh"} {
		state := "found"
		if _, err := exec.LookPath(name); err != nil {
			state = "missing"
		}
		fmt.Fprintf(w, "  %-23s %s\n", name, state)
	}
	fmt.Fprintf(w, "  LIVE  %s · …%s · %s · ECS %s · %s\n", s.Profile, s.Account[8:], s.Region, clusterLabel(s.Cluster), s.pinLabel())
	attempted := false
	probe := broker{s, func(...string) ([]byte, error) { attempted = true; return nil, errDenied }}
	for _, line := range []string{"iam create-user", "secretsmanager get-secret-value", "s3api get-object", "ec2 describe-instances --profile other"} {
		if _, err := probe.execute(strings.Fields(line)); !errors.Is(err, errDenied) || attempted {
			return errors.New("broker denial self-test failed")
		}
	}
	fmt.Fprintln(w, "  PASS  write, secret, object and profile override denied locally")
	if _, err := inspect(context.Background(), home, s, []string{"sts", "get-caller-identity"}, nil); err != nil {
		return err
	}
	fmt.Fprintln(w, "  PASS  account matched · IAM permissions and agent isolation unverified")
	return nil
}

func workspaceCommand(args []string, w io.Writer) error {
	command, args := args[0], args[1:]
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprint(w, consoleUsage)
		return nil
	}
	if command == "setup" && (slices.Equal(args, []string{"--scan"}) || slices.Equal(args, []string{"--scan", "--json"})) {
		home, _, err := localPaths()
		if err != nil {
			return err
		}
		hints, err := scanAWSConfig(home)
		if err != nil {
			return err
		}
		return printScan(w, hints, len(args) == 2)
	}
	if command == "inspect" && (len(args) < 2 || operationIndex(args) < 0) || command != "inspect" && len(args) != 0 {
		return errors.New(consoleUsage)
	}
	ui := command == "console" || command == "setup"
	if ui && !interactive() {
		return errors.New("interactive terminal required. Run permit help for other commands")
	}
	home, cwd, err := localPaths()
	if err != nil {
		return err
	}
	var s scope
	if command == "setup" {
		s, err = settings(home, cwd, nil)
	} else {
		s, err = launchScope(home, cwd)
	}
	if err != nil && !(ui && errors.Is(err, errNoSettings)) {
		return err
	}
	switch command {
	case "inspect":
		j, err := startJournal(home, cwd, "inspect", s)
		if err != nil {
			return err
		}
		data, err := inspect(context.Background(), home, s, args, j)
		if closeErr := j.close(err != nil); closeErr != nil {
			return closeErr
		}
		if err != nil {
			return err
		}
		var buf bytes.Buffer
		if err = json.Indent(&buf, data, "", "  "); err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, buf.String())
		return err
	case "doctor":
		return doctor(w, home, s)
	default:
		return newConsole(home, cwd, s, command == "setup").run()
	}
}

// Print a reviewable starting point. This does not inspect or modify IAM.
func writePolicy(w io.Writer, region string) error {
	if len(region) > 64 || !regionName.MatchString(region) {
		return errors.New("expected an AWS region")
	}
	var regional, global []string
	for key, op := range operations {
		service, _, _ := strings.Cut(key, " ")
		switch service {
		case "sts":
			continue
		case "iam", "route53", "cloudfront", "s3api":
			global = append(global, op.iam)
		default:
			regional = append(regional, op.iam)
		}
	}
	slices.Sort(regional)
	slices.Sort(global)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{
		{"Sid": "RegionalInventory", "Effect": "Allow", "Resource": "*", "Action": slices.Compact(regional), "Condition": map[string]any{"StringEquals": map[string]string{"aws:RequestedRegion": region}}},
		{"Sid": "GlobalInventory", "Effect": "Allow", "Resource": "*", "Action": global},
	}})
}
