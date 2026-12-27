package session

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/glutamate-dev/permit/internal/settings"
)

const Usage = `permit local codex|claude|sh [agent options] [task]
permit local --save --profile NAME --account ID --region REGION [--cluster NAME] [--role-id ID] [--preset NAME] [--deny IDS]
permit local --show
permit local --profile NAME --account ID --region REGION [--cluster NAME] [--role-id ID] [--preset NAME] [--deny IDS] codex|claude|sh [task]
permit aws help
permit shell-init --local
Codex    --model/-m, --no-alt-screen, resume [--last|ID], exec [--json]
Claude   --model, --effort, --continue/-c, --resume/-r [ID], --print/-p,
         --output-format, --verbose, --name/-n
Both     --version, --help, -- before a literal prompt
Native macOS sessions use a local broker. Start in the intended checkout.
The permissions saved with permit access apply and can change while a session runs.
Naming an AWS scope here starts a fixed session with only those reads.
The default preset is ecs-diagnostics. Choose aws-metadata for broader reads.
Use --deny with comma-separated AWS rule IDs to disable individual operations.
ECS defaults to all clusters in the selected region. Use --cluster NAME to pin
one or --cluster - for listing only. Review permissions with permit rules.`

func protectedPaths(home string) ([]string, error) {
	awsDir := filepath.Join(home, ".aws")
	targets := []string{awsDir, settings.Root(home), settings.Dir(home)}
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
	targets = append(targets, AWSPaths...)
	if cli, err := exec.LookPath("aws"); err == nil && filepath.IsAbs(cli) {
		targets = append(targets, cli)
	}
	return ResolvePaths(targets)
}

// Seatbelt matches physical paths. Keep the lexical paths as well in case a
// symlink is replaced. The last path elements may not exist yet.
func ResolvePaths(targets []string) ([]string, error) {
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

var HostProgram = os.Executable

// Options is the same for every session. Permissions can change while it
// runs, so the sandbox always protects what any provider might need.
type Options struct {
	Banner string
	// Protected adds host files referenced by saved grants.
	Protected []string
}

func (s Options) LinkClients(path, exe string) error {
	for _, alias := range []string{"aws", "permit", "kubectl", "git"} {
		if err := os.Symlink(exe, filepath.Join(path, alias)); err != nil {
			return err
		}
	}
	return nil
}

// HostPaths lists the credentials and programs of every provider.
func HostPaths(home string) ([]string, error) {
	kube, err := KubePaths(home)
	if err != nil {
		return nil, err
	}
	paths := append(kube, gitCredentials(home)...)
	for _, name := range []string{".pgpass", ".pg_service.conf", ".postgresql", ".my.cnf", ".mylogin.cnf", ".mysql_history", ".mysqlsh"} {
		paths = append(paths, filepath.Join(home, name))
	}
	return ResolvePaths(paths)
}

func Build(agent string, forward []string, path, home, workspace string, options Options) (*exec.Cmd, error) {
	note := guidance(path)
	protected, err := protectedPaths(home)
	if err != nil {
		return nil, err
	}
	host, err := HostPaths(home)
	if err != nil {
		return nil, err
	}
	protected = append(protected, host...)
	protected = append(protected, options.Protected...)
	slices.Sort(protected)
	protected = slices.Compact(protected)
	checkout := StandardCheckout(workspace)
	exe, err := HostProgram()
	if err != nil {
		return nil, err
	}
	readOnly, err := settings.ProjectPaths(home, workspace)
	if err != nil {
		return nil, err
	}
	readOnly = append(readOnly, exe)
	if checkout {
		readOnly = append(readOnly, GitControls(workspace)...)
	}
	program, err := ResolvePaths(readOnly)
	if err != nil {
		return nil, err
	}
	var cmd *exec.Cmd
	switch agent {
	case "codex":
		// Avoid a shared daemon inheriting another session's environment.
		permissions := `permissions.permit.filesystem={":root"="read",":workspace_roots"="write",":tmpdir"="write",":slash_tmp"="write"`
		if checkout {
			// Codex keeps .git read-only by default. The files that can name
			// programs stay read-only below.
			permissions += "," + strconv.Quote(filepath.Join(workspace, ".git")) + `="write"`
		}
		for _, dir := range protected {
			permissions += "," + strconv.Quote(dir) + `="deny"`
		}
		// The host may run this binary and use the Git controls after the session.
		for _, file := range program {
			permissions += "," + strconv.Quote(file) + `="read"`
		}
		permissions += "}"
		args := []string{"--no-daemon", "-a", "never", "-c", `default_permissions="permit"`, "-c", permissions, "-c", "permissions.permit.network.enabled=false"}
		// An empty launch must open the normal prompt without sending a turn.
		args = append(args, "-c", "developer_instructions="+strconv.Quote(note))
		args = append(args, forward...)
		cmd = exec.Command("codex", args...)
	case "claude", "sh":
		args, err := Seatbelt(agent, home, workspace, program, protected)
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
			args = append(args, forward...)
		}
		cmd = exec.Command("/usr/bin/sandbox-exec", args...)
	default:
		return nil, errors.New(Usage)
	}
	cmd.Env = environment(path)
	return cmd, nil
}
