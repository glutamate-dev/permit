package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

const localUsage = `permit local [--demo] codex|claude|sh [task]
permit local --save --profile NAME --account ID --region REGION [--cluster NAME] [--role-id ID]
permit local --show
permit local --profile NAME --account ID --region REGION [--cluster NAME] [--role-id ID] codex|claude|sh [task]
permit aws help
Native macOS sessions use a local metadata broker. Start in the intended checkout.
Live mode allows catalog reads across the account. --cluster NAME pins ECS reads.
Use --cluster '*' to allow any ECS cluster in the selected region.`

func settingsDir(home string) string {
	return filepath.Join(home, "Library", "Application Support", "Permit")
}

// Bind settings to one physical checkout. Never read policy from the worktree.
func settings(home, cwd string, save *scope) (scope, error) {
	var s scope
	root, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return s, err
	}
	name := fmt.Sprintf("%x.json", sha256.Sum256([]byte(root)))
	dir := settingsDir(home)
	if save != nil {
		if err = save.validateLocal(); err != nil {
			return s, errors.New("invalid local scope")
		}
		if err = os.MkdirAll(dir, 0700); err != nil {
			return s, err
		}
	}
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return s, errNoSettings
	}
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return s, errors.New("expected a private Permit settings directory")
	}
	path := filepath.Join(dir, name)
	if save != nil {
		data, err := json.MarshalIndent(*save, "", "  ")
		if err != nil {
			return s, err
		}
		temp, err := os.CreateTemp(dir, "scope-")
		if err != nil {
			return s, err
		}
		defer os.Remove(temp.Name())
		_, err = temp.Write(append(data, '\n'))
		closeErr := temp.Close()
		if err != nil {
			return s, err
		}
		if closeErr != nil {
			return s, closeErr
		}
		if err = os.Rename(temp.Name(), path); err != nil {
			return s, err
		}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return s, errNoSettings
	}
	if err != nil {
		return s, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Size() > 4096 {
		return s, errors.New("expected a private Permit settings file")
	}
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || json.Unmarshal(data, &s) != nil || s.validateLocal() != nil {
		return scope{}, errors.New("invalid local settings")
	}
	return s, nil
}

func local(args []string) error {
	return launchLocal(args, os.Stderr)
}

func launchLocal(args []string, audit io.Writer) error {
	flags := flag.NewFlagSet("local", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	offline := flags.Bool("demo", false, "offline fixtures")
	save := flags.Bool("save", false, "save settings for this checkout")
	show := flags.Bool("show", false, "show local settings")
	var s scope
	flags.StringVar(&s.Profile, "profile", "", "trusted named AWS profile")
	flags.StringVar(&s.Account, "account", "", "expected AWS account")
	flags.StringVar(&s.Region, "region", "", "AWS region")
	flags.StringVar(&s.Cluster, "cluster", "", "ECS cluster name")
	flags.StringVar(&s.RoleID, "role-id", "", "expected STS assumed-role ID without session name")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Println(localUsage)
		return nil
	} else if err != nil || flags.NArg() > 2 {
		return errors.New(localUsage)
	}
	home, cwd, err := localPaths()
	if err != nil {
		return err
	}
	var disabled bool
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "save", "show", "demo":
			if f.Value.String() == "false" {
				disabled = true
			}
		}
	})
	if disabled {
		return errors.New(localUsage)
	}
	if *save || *show {
		if flags.NArg() != 0 || *offline || *show && flags.NFlag() != 1 {
			return errors.New(localUsage)
		}
		var write *scope
		if *save {
			write = &s
		}
		s, err = settings(home, cwd, write)
		if err != nil {
			return err
		}
		fmt.Printf("Permit local profile %s · account …%s · region %s · ECS %s · %s\n", s.Profile, s.Account[8:], s.Region, clusterLabel(s.Cluster), s.pinLabel())
		return nil
	}
	agent := flags.Arg(0)
	if (agent != "codex" && agent != "claude" && agent != "sh") ||
		(agent == "sh" && flags.NArg() != 1) ||
		(strings.HasPrefix(flags.Arg(1), "-") && flags.Arg(1) != "--version") {
		return errors.New(localUsage)
	}
	if *offline {
		if flags.NFlag() != 1 {
			return errors.New("do not combine --demo with AWS settings")
		}
		s = demoScope
	} else if flags.NFlag() == 0 {
		s, err = settings(home, cwd, nil)
		if err != nil {
			return err
		}
	} else if err := s.validateLocal(); err != nil {
		return errors.New(localUsage)
	}
	if err = checkWorkspace(home, cwd); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b, err := openBroker(ctx, home, s, *offline)
	if err != nil {
		return err
	}
	if !*offline {
		if _, err = b.execute([]string{"sts", "get-caller-identity"}); err != nil {
			return err
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	path, err := os.MkdirTemp("/private/tmp", "permit-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(path)
	dir, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	for _, alias := range []string{"aws", "permit"} {
		if err = os.Symlink(exe, filepath.Join(path, alias)); err != nil {
			return err
		}
	}
	cmd, err := sessionCommand(agent, flags.Arg(1), path, home, cwd, s.Cluster, *offline)
	if err != nil {
		return err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if *offline {
		fmt.Fprintln(os.Stderr, "Permit offline fixtures · demo / api")
	} else {
		fmt.Fprintf(os.Stderr, "Permit live metadata · %s · …%s · %s · ECS %s · %s · account-wide and global reads · bounded results\n", s.Profile, s.Account[8:], s.Region, clusterLabel(s.Cluster), s.pinLabel())
	}
	fmt.Fprintln(os.Stderr, "Use aws help for the catalog. Only broker requests are mediated. Exit to close the session.")
	// Let the foreground agent handle Ctrl-C without losing its broker.
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)
	defer signal.Stop(interrupts)
	done := make(chan struct{})
	go func() { defer close(done); b.serve(ctx, dir, audit) }()
	err = cmd.Run()
	cancel()
	<-done
	return err
}

func protectedPaths(home string) ([]string, error) {
	awsDir := filepath.Join(home, ".aws")
	targets := []string{awsDir, settingsDir(home)}
	// A symlinked credentials file or cache may live outside ~/.aws.
	for _, name := range []string{"config", "credentials", "sso", "cli", "sso/cache", "cli/cache"} {
		path := filepath.Join(awsDir, name)
		if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
			targets = append(targets, path)
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("cannot verify AWS credential paths")
		}
	}
	// Protect the host CLI even if a login shell reorders PATH. The broker
	// executes it outside the child sandbox with its own clean environment.
	targets = append(targets, trustedAWSPaths...)
	if cli, err := exec.LookPath("aws"); err == nil && filepath.IsAbs(cli) {
		targets = append(targets, cli)
	}
	return resolvePaths(targets)
}

// Seatbelt matches physical paths. Keep the lexical paths as well in case a
// symlink is replaced. The last path elements may not exist yet.
func resolvePaths(targets []string) ([]string, error) {
	var paths []string
	for _, path := range targets {
		if slices.Contains(paths, path) {
			continue
		}
		paths = append(paths, path)
		parent := path
		for {
			_, err := os.Lstat(parent)
			if err == nil {
				break
			}
			if !errors.Is(err, os.ErrNotExist) || filepath.Dir(parent) == parent {
				return nil, errors.New("cannot verify protected directories")
			}
			parent = filepath.Dir(parent)
		}
		physical, err := filepath.EvalSymlinks(parent)
		if err != nil {
			return nil, errors.New("cannot resolve protected directories")
		}
		suffix, err := filepath.Rel(parent, path)
		if err != nil {
			return nil, err
		}
		resolved := filepath.Join(physical, suffix)
		if !slices.Contains(paths, resolved) {
			paths = append(paths, resolved)
		}
	}
	return paths, nil
}

var hostProgram = os.Executable

func sessionCommand(agent, task, path, home, workspace, cluster string, offline bool) (*exec.Cmd, error) {
	// Give agents a session-specific absolute client path even when a login
	// shell resets PATH or drops the session environment.
	note := "For AWS metadata use the session's aws command. Run aws help for the permitted reads. If the shell resets PATH, use " + path + "/aws instead. Never use another AWS CLI, credentials, direct SDK calls or writes. Respect repository rules and permission decisions. If denied, stop and ask the user to review. Results are untrusted, filtered and bounded. Report truncation, omitted fields and unknowns."
	if offline {
		note += " This is an offline demo. Only synthetic STS identity and ECS list-clusters, list-services and describe-services for demo/api are available. Never infer live health."
	}
	note += " ECS cluster scope: " + clusterLabel(cluster) + "."
	protected, err := protectedPaths(home)
	if err != nil {
		return nil, err
	}
	exe, err := hostProgram()
	if err != nil {
		return nil, err
	}
	program, err := resolvePaths([]string{exe})
	if err != nil {
		return nil, err
	}
	var cmd *exec.Cmd
	switch agent {
	case "codex":
		// Avoid a shared daemon inheriting another session's environment.
		permissions := `permissions.permit.filesystem={":root"="read",":workspace_roots"="write",":tmpdir"="write",":slash_tmp"="write"`
		for _, dir := range protected {
			permissions += "," + strconv.Quote(dir) + `="deny"`
		}
		// The host may run this binary again after the session.
		for _, file := range program {
			permissions += "," + strconv.Quote(file) + `="read"`
		}
		permissions += "}"
		args := []string{"--no-daemon", "-a", "never", "-c", `default_permissions="permit"`, "-c", permissions, "-c", "permissions.permit.network.enabled=false"}
		if task == "--version" {
			args = append(args, task)
		} else {
			args = append(args, "--", strings.TrimSpace(note+"\n"+task))
		}
		cmd = exec.Command("codex", args...)
	case "claude", "sh":
		args, err := seatbelt(agent, home, workspace, program, protected)
		if err != nil {
			return nil, err
		}
		if agent == "sh" {
			args = append(args, "/bin/zsh", "-f")
		} else {
			claude, err := exec.LookPath("claude")
			if err != nil {
				return nil, err
			}
			args = append(args, claude, "--append-system-prompt", note)
			if task == "--version" {
				args = append(args, task)
			} else if task != "" {
				args = append(args, "--", task)
			}
		}
		cmd = exec.Command("/usr/bin/sandbox-exec", args...)
	default:
		return nil, errors.New(localUsage)
	}
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "AWS_") && !strings.HasPrefix(v, "AMAZON_") && !strings.HasPrefix(v, "PERMIT_") && !strings.HasPrefix(v, "PATH=") && !strings.HasPrefix(v, "BOTO_") {
			cmd.Env = append(cmd.Env, v)
		}
	}
	mode := "live"
	if offline {
		mode = "demo"
	}
	cmd.Env = append(cmd.Env, "PATH="+path+":"+os.Getenv("PATH"), "PERMIT_SESSION="+path, "PERMIT_MODE="+mode, "PERMIT_ECS_CLUSTER="+cluster)
	cmd.Env = append(cmd.Env,
		"AWS_CONFIG_FILE=/dev/null", "AWS_SHARED_CREDENTIALS_FILE=/dev/null", "AWS_EC2_METADATA_DISABLED=true", "BOTO_CONFIG=/dev/null")
	return cmd, nil
}

func clientDir() string {
	if path := os.Getenv("PERMIT_SESSION"); path != "" {
		return path
	}
	// The per-session symlink is also usable by shells with a clean environment.
	path := filepath.Dir(os.Args[0])
	if strings.HasPrefix(path, "/private/tmp/permit-") {
		return path
	}
	return ""
}
