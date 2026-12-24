package session

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/glutamate-dev/permit/internal/database"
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
Native macOS sessions use a local metadata broker. Start in the intended checkout.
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

type Options struct {
	Preset, Deny string
	Git          *GitAccess
	Kube         *KubeAccess
	Changes      bool
	Banner       string
	Cluster      string
	Database     database.Kind
}

func (s Options) LinkClients(path, exe string) error {
	aliases := []string{"aws", "permit"}
	if s.Kube != nil {
		aliases = append(aliases, "kubectl")
	}
	if s.Git != nil {
		aliases = append(aliases, "git")
	}
	for _, alias := range aliases {
		if err := os.Symlink(exe, filepath.Join(path, alias)); err != nil {
			return err
		}
	}
	return nil
}

func Build(agent string, forward []string, path, home, workspace string, options Options) (*exec.Cmd, error) {
	note := options.guidance(path)
	protected, err := protectedPaths(home)
	if err != nil {
		return nil, err
	}
	if options.Database != "" || options.Changes {
		extra, err := ResolvePaths([]string{
			filepath.Join(home, ".pgpass"),
			filepath.Join(home, ".pg_service.conf"),
			filepath.Join(home, ".postgresql"),
			filepath.Join(home, ".my.cnf"),
			filepath.Join(home, ".mylogin.cnf"),
			filepath.Join(home, ".mysql_history"),
			filepath.Join(home, ".mysqlsh"),
		})
		if err != nil {
			return nil, err
		}
		protected = append(protected, extra...)
	}
	if options.Kube != nil {
		protected = append(protected, options.Kube.Protected...)
	} else if options.Changes {
		paths, err := KubePaths(home)
		if err != nil {
			return nil, err
		}
		extra, err := ResolvePaths(paths)
		if err != nil {
			return nil, err
		}
		protected = append(protected, extra...)
	}
	if options.Git != nil {
		protected = append(protected, options.Git.Protected...)
	}
	exe, err := HostProgram()
	if err != nil {
		return nil, err
	}
	readOnly, err := settings.ProjectPaths(home, workspace)
	if err != nil {
		return nil, err
	}
	readOnly = append(readOnly, exe)
	if options.Git != nil {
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
		if options.Git != nil {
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
	cmd.Env = options.environment(path)
	return cmd, nil
}

type KubeAccess struct{ Protected []string }
type GitAccess struct {
	Protected []string
	Remote    string
	Attach    func(*os.Root)
}
