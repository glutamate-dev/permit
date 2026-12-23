# Permit

Run Codex, Claude Code or Zsh with an `aws` proxy and a local sandbox on
macOS. The agent uses AWS command syntax. A separate host process validates
each request, checks identity, runs the AWS CLI and returns selected metadata.
The agent gets no AWS keys from Permit. No tool server, shell startup edits,
repository hooks or persistent agent configuration are required.

**Before production use**, choose a dedicated, independently restricted AWS
role and review the [trust boundary](#local-trust-boundary). Permit covers
a specific catalog of reads in one account and region, plus global services.
It cannot guarantee isolation from other credentials or privileged tools.

## Install on macOS

Homebrew builds the latest commit on `main`. Use the Permit repository
itself as the tap and install the development build.

```sh
brew tap glutamate-dev/permit https://github.com/glutamate-dev/permit.git
brew install --HEAD glutamate-dev/permit/permit
```

To pick up new commits, run `brew upgrade --fetch-HEAD glutamate-dev/permit/permit`.
Homebrew handles Go at build time. Live reads require AWS CLI v2, and
launching Codex or Claude Code requires the corresponding agent.

To build from a checkout with Go 1.24+, run `go install .` and put your Go
bin directory on PATH. You can also run `go build .` and use `./permit`
in place of `permit` below.

## Try it in a minute

The demo needs no Docker, AWS CLI, AWS account or agent login.

```sh
permit console --demo
```

Press `/`, type `describe-services` and press Enter. Press Enter to edit the
example, then Enter to run it. The synthetic service has one running task
out of four desired. Press Esc, then `l` and choose Zsh. Try these commands
**inside the demo shell**.

```sh
aws help
aws ecs list-clusters
aws ecs describe-services --cluster demo --services api \
  --query 'services[0].[serviceName,runningCount,desiredCount]' --output text
aws ecs update-service --cluster demo --service api
exit
```

The proxy denies the update. Exit returns to the activity view. Press
`h` for saved demo sessions, or run `permit status --demo` later. The demo
contains only a synthetic STS account, three ECS reads and an ECS count
summary. Launching a coding agent, even in demo mode, can contact its model
provider. Use Zsh to keep the exercise offline.

For scripts and CI, run without a terminal.

```sh
permit doctor --demo
permit inspect --demo ecs list-clusters
permit inspect --demo ecs describe-services --cluster demo --services api
```

## Local AWS reads on macOS

Launch from the directory where you want the agent to work. Bare `permit`
opens the console on a terminal and prints help when piped.

### Start in a new repository

From the checkout root, run `permit codex`, `permit claude` or `permit sh`.
In a terminal, these commands open setup if needed and start the session
after you save. Use `permit setup` to configure access without launching.

If you already set up another checkout, **reuse its scope with one approval**.
Use ↑/↓ to review saved scopes. Check the directory, profile, account,
region, ECS limit and role ID. Press `y` to verify with STS. For a pinned
role, a match saves a copy for this directory and continues. An account-only
scope requires a second confirmation of the identity and pins the role if
available. Press `n` for fresh setup or Esc to cancel from the reuse screen.

Suggestions come from private local settings, including scopes from
`local --save` and potentially deleted checkouts. Identical scopes appear
once. Saving a copy keeps checkouts independent. Later edits to one copy
do not update or revoke the others. No checkout receives access automatically.

### Configure a new scope

1. Review the intended permissions with your AWS administrator. Run
   `permit policy --region eu-central-1` to print a JSON **allow policy
   template**. It makes no cloud calls or IAM changes. Remove unnecessary
   operations. The template uses `Resource: "*"`, restricts regional actions
   by requested region and lists global actions separately. It cannot revoke
   other grants or impose Permit's field projection, ECS pin or result limits.
   Some underlying APIs return sensitive data to the host before filtering.
2. Install AWS CLI v2 at `/opt/homebrew/bin/aws` or `/usr/local/bin/aws`.
   Sign in to a trusted named profile outside Permit. Independently confirm
   the intended 12-digit account and role.
3. Open setup as described above. Permit scans `~/.aws/config` and
   opens a profile picker if it finds several options. A single profile
   fills the form automatically. Check the suggested account and region,
   enter any missing values and choose an optional ECS cluster. Leave
   the cluster empty for **any cluster in the selected region**. Enter a
   name to pin cluster-specific calls, or `-` for listing only. Existing
   listing-only settings reopen as `-` and keep their restriction. The old
   `*` spelling still works for all clusters.
   This setting does not restrict other services or account-level ECS reads.
4. Review the scope, press `y` to check STS, then review the returned identity
   and press `y` to save. For an assumed role, Permit pins its unique role ID
   across refreshed sessions. Other identities get an account-only warning.
   A successful check does not verify IAM permissions.
5. Run `permit doctor` to check local programs, denial rules and STS identity.
   Missing optional launchers are informational. Try a filtered live read
   with `permit inspect ec2 describe-vpcs` before launching an agent.

To preview discovery without a terminal, AWS CLI, network calls or writes,
run `permit setup --scan` or `permit setup --scan --json`. These commands
show profile names and regions, with only the final four digits of the
account field. Profile names themselves can identify accounts.

Discovery uses the profile's `region` and takes the suggested account from
`sso_account_id` or the target `role_arn`. Missing or ambiguous hints stay
blank. The scan ignores SSO sign-in regions, source profiles, environment
overrides and repository files. It never runs credential helpers or opens
the shared credentials file or token caches. Enter values manually if the
config is a symlink, exceeds 1 MiB or cannot be read.

Use Ctrl-P in the form to reopen the picker. Ctrl-L (also Ctrl-P when no
profiles were found) asks the trusted AWS CLI for additional profile names,
including credentials-only profiles. Switching profiles clears the previous
account, region and ECS scope before applying suggestions. Reopening setup
preserves the checkout's existing values until you change them.

The private settings file in `~/Library/Application Support/Permit` is keyed
by physical directory. It contains the scope and optional role ID. No keys,
tokens or role session names are saved. Setup always edits the current
directory. Launchers, the console, `doctor`, `inspect` and `local --show`
use the nearest saved scope up to and including the first directory with a
`.git` entry. Lookup stops before the home directory or filesystem root.
Nested repositories and linked worktrees can reuse a scope after approval. A subdirectory
launch keeps that subdirectory as the workspace. Legacy settings retain
account-only checks until you repeat setup.

For noninteractive configuration, `local --save` validates the syntax and
writes settings without calling AWS. Supply `--role-id` with the expected
assumed-role ID (the portion of STS UserId before the colon) to pin it.
Omitting this flag replaces any previous role pin with account-only checks.
Supply all scope flags before a launcher without `--save` for one run.
Partial flags never inherit saved values. Omitting `--cluster` on a new save
or explicit one-off scope enables all clusters. Use `--cluster -` for
listing only. This default applies to the native broker. The separate
container experiment still requires explicit inventory selection.

```sh
permit local --save --profile diagnostics --account 123456789012 --region eu-central-1 --cluster demo
permit local --show
permit doctor
```

### Use your usual agent commands

After setup, preview the native functions and enable them in a trusted
Bash or Zsh session with no conflicting aliases or functions.

```sh
permit shell-init --local
eval "$(permit shell-init --local)"
type codex claude
codex
claude --continue
permit status
```

For future shells, copy the two printed function definitions into your
`~/.zshrc` or `~/.bashrc` once. They use the absolute path to Permit.
Regenerate them if that path changes. Permit leaves startup files alone.
To try the same integration with synthetic AWS data, use
`eval "$(permit shell-init --local --demo)"` in a fresh shell. Agent
launches can still contact the model provider.

The functions route every invocation in that shell through Permit.
Bare interactive launches offer setup when no scope exists. Noninteractive
launches and calls with tasks or options still require prior setup. Cancellation,
invalid settings and launch failures stop without starting a bare agent. Plain
`--version` and `--help` use the sandbox without AWS or a saved scope.
Use `unset -f codex claude` to remove the functions from the current shell.
Direct executable paths, `command codex`, IDEs and other shells can still
launch agents outside Permit. The older `permit shell-init` without
`--local` targets Docker.

Existing logins and session stores stay in place. Common forms include
`codex resume --last`, `codex exec --json "task"`, `claude -r` and
`claude --model opus -p "task"`. Use `permit local --help` for supported
flags. Workspace, server and permission overrides are rejected. Use `--`
before a literal prompt that looks like a flag or subcommand. Codex receives
the AWS guidance through a session-only `developer_instructions` override,
which takes precedence over that config key for this launch. Opening Codex
without a prompt sends no initial task from Permit. Claude gets an appended
system prompt. No agent configuration files are edited by Permit.

### Console keys

| Key | Action |
| --- | --- |
| `/` | Filter operations. Enter keeps the filter, Esc from the list clears it |
| ↑ ↓ or `k` `j` | Select a read or scroll. Use `g` and `G` for the ends |
| Enter | Edit the selected example. Enter again runs it |
| `:` | Type an AWS read directly. No shell, pipes or quoting |
| ← → | Pan across long JSON lines |
| `l` | Launch an agent or Zsh. Exit the child to resume the console |
| `a` then `h` | Review up to 200 in-memory events, then open saved sessions |
| `t` / `r` in saved sessions | Toggle individual events or totals / refresh |
| `s` | Edit live settings. Demo mode stays offline |
| `?` / Esc / `q` | Help, back or quit |

Use a terminal at least 52 columns by 16 rows. Wider terminals show IAM
actions and returned fields beside the list. Use ← and → to edit, Home and End
to jump, and Ctrl-U to clear an input. Esc
cancels a pending console read. Set `NO_COLOR=1` for monochrome.

### Start a session

Use the launcher in the console or run one of these commands directly.

```sh
permit local codex "Use aws to inspect the ECS deployment counts"
permit local claude
permit local sh
```

The launcher prepends a temporary directory to PATH with an `aws` executable
pointing to Permit. Both agents get its absolute path for shells that reset
PATH. Exit stops the broker. Ordinary sessions outside Permit are unchanged.
Respect agent approval prompts. No permissions are auto-approved by Permit.

- `aws help`, `aws eks help` and `aws eks describe-cluster help` show the
  catalog, syntax and fields. In a clean environment help can show the full
  catalog. The host enforces the active scope on every read.
- The 72 AWS operations include ECS, EKS, EC2 networking, load balancers,
  RDS, CloudFormation, Lambda and S3 bucket inventory. Use one value per
  option except `ecs describe-services --services`, which accepts 1–10
  space-separated values. Both `--name value` and `--name=value` work for
  single values. Matching `--region`, `--no-cli-pager` and JSON output are supported.
  Writes, credentials, object contents, log events, endpoint overrides and
  unknown options are denied. See [policy.go](policy.go) for exact coverage.
- The session proxy applies `--query` (JMESPath) and `--output json|text`
  locally **after** filtering. Text is intended for simple scalar and
  tabular selections. Querying an omitted field can return null. The console
  editor and `permit inspect` return JSON. Use the shell for queries and pipes.
- Most reads return one API page by default. Where help lists `--max-items`,
  request 1–1000 paginator items. More pages can cost time and money.
  `_permitTruncated` flags recognized continuation markers. `_permitOmitted`
  lists catalog fields where filtering withheld a value, such as an alarm
  name containing spaces. It never includes the value. Text and query output
  also warn on stderr. Missing resources or fields never prove absence.
- `aws ecs list-services` is bounded to 100. The Permit extension
  `aws ecs service-status --cluster NAME` describes those services in
  batches of ten and reports missing counts under `unknown`.
- For offline discovery outside a session, run `permit aws help`. For an
  offline shell, use `permit local --demo sh`.

The session accepts short ECS names and matching cluster and cluster-qualified
service ARNs. For example, inside the demo shell you can use the identifiers
from each read directly in the next one.

```sh
cluster=$(aws ecs list-clusters --query 'clusterArns[0]' --output text)
service=$(aws ecs list-services --cluster "$cluster" --query 'serviceArns[0]' --output text)
aws ecs describe-services --cluster "$cluster" --services "$service" \
  --query 'services[0].[serviceName,runningCount,desiredCount,deployments[0].rolloutState]' --output text
```

Without a pin, omitting `--cluster` uses the cluster named `default`.
Specify any other cluster explicitly, including a non-default pinned cluster.
Account, region and cluster mismatches stop at the broker.

| Feedback | Exit | Next step |
| --- | --- | --- |
| `[usage]` | 2 | Correct the same read using `aws SERVICE OPERATION help` |
| `[scope]` | 3 | Stop this request. The target is outside the session scope |
| `[policy]` | 3 | Stop this request. Writes and unsupported operations or options are blocked |
| Other failures | 1 | Check the session, host login, IAM or local recording error |

Agents are instructed to correct usage errors independently and keep working
on unrelated allowed tasks after a block. Permit never grants broader access
on retry.

### Review saved activity

```sh
permit status
permit status --since 2h --events
permit status --demo --json
```

The report includes sessions with activity in the last 24 hours by default,
newest first. Times are UTC. Totals cover the whole selected session.
`--events` shows individual outcomes in order. `--demo` selects synthetic
sessions only. In the console press `a`, then `h`, then `t` for events.
Demo consoles show only demo sessions.

The host records native launches (including demo launches), live console
reads and live `permit inspect` requests under
`~/Library/Application Support/Permit/history`. Standalone demo reads,
setup and doctor checks, local formatting errors and transcript imports
stay out of this history. A read counts one successful broker request,
including any internal identity checks, pagination or batches. Service row
counts can include repeated results. Partial responses are flagged.
These records cannot establish which results the agent used or whether
other tools changed infrastructure.

Each private session file contains timestamps, launcher, a safe directory
basename, account suffix, region, demo flag, recognized operation names,
decisions, outcomes and counts. Unknown actions are labeled `unknown`.
Permit stores no prompts, command arguments, response values or credentials.
It syncs the decision before executing a broker read and the outcome before
returning data. Recording failures stop protected reads. A pending read
without a recorded outcome after interruption is marked `unconfirmed`.
On session creation Permit prunes closed files older than 30 days or beyond
a 1 GiB history budget, oldest first. Active files can exceed this budget.
History stays on this Mac and has no independent integrity guarantee.

### Local trust boundary

Claude and Codex start without an STS check. If your AWS login expires,
you can keep working and sign in again on the host without restarting the
agent. The host constructs AWS CLI arguments from the allowlist and checks
STS before each live service call and at live Zsh startup. STS and the service CLI
run separately. Trust the installed CLI, profile, credential helpers, history
settings and stability of the host environment. Host responses can contain
sensitive fields such as Lambda environment variables and ECS task definitions.
Only share approved metadata with your agent and model provider.

The launcher strips AWS environment settings, disables default credential
files and asks the sandbox to block the AWS directory, known credential
symlinks, Permit settings and known host AWS executables. Codex uses a
temporary workspace-write permission profile with shell network and escalation
disabled. Zsh uses macOS `sandbox-exec` with network access denied. Claude
uses the same file restrictions and retains network access for the model.
The sandbox does not turn an arbitrary AWS SDK into a mediated client.

Claude and Zsh can write only to the launch directory, temporary directories,
`~/Library/Caches`, `~/.cache`, `~/.npm` and `~/go/pkg`. Claude can also write
its own state in `~/.claude` (or `CLAUDE_CONFIG_DIR`) and `~/.claude.json`.
`/opt/homebrew`, `/usr/local` and the Permit binary stay read-only because
the host runs code from them outside the sandbox. Launching apps, sending
Apple events and creating launchd jobs are denied. Permit refuses to start in
your home directory, its parents or those tool directories. As a result,
these fail inside a session.

- `brew install`, global tool installs and agent self-updates
- Browser logins. Sign in to the agent before starting Permit
- Writes to other repositories, and commits from a linked Git worktree whose
  main repository is elsewhere
- Rebuilding the Permit binary that started the session. Use `go build -o`

Alternate binaries, copied credentials, other integrations, privileged
helpers and hostile same-user processes remain risks. A reachable Docker or
Colima socket can bypass the file rules from Claude, which also has network
access. Code left in the workspace, caches or `~/.claude` (including hooks and
settings) can run in later sessions without a sandbox. Review changes there
as you would any agent's output. A private directory
in `/private/tmp` holds requests and filtered responses during the session.
Abrupt termination can leave files behind. The sandbox blocks the Permit
settings and history directory. A process outside the sandbox with the
same user privileges can alter local history.

For development, run `go test -race ./...` and `go vet ./...`. On macOS,
after `go build .`, run the native tests with Codex and Claude installed.

```sh
PERMIT_TEST_NATIVE=1 go test -race -count=1 -run '^TestNative' .
```

This runs deterministic
shell probes under the launchers' sandbox policies using synthetic files and
the real proxy. It checks Git worktree access, workspace edits, SQLite and
offline npm scripts when available, and HTTP to a local test server.
It also tries to change host code, swap protected directories
and launch a background app or launchd job outside the sandbox. It does not
start a hosted conversation or call AWS.

See the [design](DESIGN.md), [roadmap](ROADMAP.md), [local observer](#inspect-a-session-locally)
and the separate [container experiment](#container-experiment).

## Inspect a session locally

From a checkout, try the synthetic session included in the repository.

```sh
permit observe testdata/example.jsonl
```

To review the last day across local sessions, run this from any directory.

```sh
permit observe --since 24h
```

With a positive duration such as `30m` or `24h` and no file arguments,
Permit recursively searches `~/.claude/projects` and `~/.codex/sessions`
for regular `.jsonl` files, skipping symlinks. The report shows the file
counts and UTC window. Input numbers follow sorted paths within each
directory, Claude first. Missing directories contribute zero files.

To limit the search to specific files, list them after the options, for
example `permit observe --since 2h SESSION.jsonl`. Without a duration,
Permit requires explicit files and includes all dates.

Permit scans entire files to link results. The window includes both endpoints
and uses the request time or standalone completion time, regardless of file
modification time. Undated calls are counted separately and excluded from
windowed reports. Import and skipped counts cover all scanned records.

Use trusted local files. Records can contain sensitive data and are read in
memory. Lines over 16 MiB stop the import. Observation requires no Docker,
AWS login, agent installation or network connection. There are no uploads
or history database.

The timeline combines Claude assistant Bash requests and Codex response_item
exec_command calls in UTC order. It also reads Codex item_completed
CommandExecution events. Standalone completions use the event timestamp and
report structured exit or failure information, including declines. When a
single completion ID matches a unique Codex request ID in the same file, the
request row carries that status and is counted once. Explicit input numbers
follow command-line order. Missing or invalid timestamps sort last. The AWS summary
counts command prefixes (including declines) by a small allowlist of service
and operation names. For Codex completion records it recognizes simple sh,
bash and zsh -c or -lc wrappers. It checks the first whitespace-separated
words and can miss wrappers, scripts and SDKs.

Permit links a Claude tool_result or Codex function_call_output to a request
when exactly one recognized request and one result share a nonempty ID in
the same input and agent format. Claude's explicit is_error flag can mark
a tool error. Permit does not interpret output text or print IDs, paths,
prompts, arguments or output. A linked result alone cannot establish
successful execution, API authorization or infrastructure changes.

Repeated requests and files count again. Read the report as follows.

- **Shell coverage** counts recognized requests without linked results and
  timeline entries without usable timestamps. Standalone completions do
  not imply a separate request was recorded.
- **Import** counts malformed records or blocks (including truncated JSON),
  unsupported records and results without an unambiguous owner. A result
  with no matching request could belong to any tool.
- **Skipped** counts familiar messages and metadata, other tool calls and
  their uniquely matched results, and custom or MCP tool records. Permit
  does not inspect wrapper code for nested commands. Zero import warnings
  cannot establish that every shell command was recorded.

Local Claude Code and Codex transcripts have been checked. The Codex
exec_command request format has only been tested with synthetic examples.

## Container experiment

Explore AWS diagnostics with Claude Code or Codex in a disposable container.
Choose a static snapshot or live read-only inventory. The host refreshes a fixed
set of STS and ECS reads. The stock AWS CLI in the container queries a local copy.
There is no general AWS proxy or write approval path.

## Try it locally

Use macOS or Linux with Go 1.24+, a local Docker-compatible runtime and BuildKit.
The build downloads the agent binaries and AWS CLI. Run inside this checkout.

```sh
go build .
docker build -t permit-local:dev .
./permit run sh
```

Inside the container try these commands. The first shows one running task out
of four and a failed primary deployment. The other two should be denied.

```sh
aws ecs describe-services --cluster demo --services api
aws ecs describe-services --cluster demo --services other
aws ecs list-clusters
exit
```

## Live AWS inventory

Install AWS CLI v2 on the host. Sign into a trusted named profile and verify
the intended account ID independently. Prefer a dedicated role granting only
ecs:ListClusters, plus ecs:ListServices and ecs:DescribeServices when needed.
Permit does not create a role or narrow the permissions of your host profile.
Use standard commercial AWS regions. Replace the example values below.

```sh
./permit run --profile diagnostics --account 123456789012 --region eu-central-1 \
  --cluster demo --service api sh
```

Inside the container these commands read the current projection.

```sh
aws sts get-caller-identity
aws ecs list-clusters
aws ecs list-services --cluster demo
aws ecs describe-services --cluster demo --services api
```

The base scope includes the host caller identity (including its ARN and user
ID) and all cluster ARNs in the region. Adding --cluster shares all service
ARNs in that cluster. Adding --service also shares selected status and count
fields for that service. Use names for both options. Other API operations
and extra request fields are unsupported. Results are pinned to the host
region regardless of client region overrides.

The host checks the account before each collection. It refreshes once a
minute, removing the view on failure. The built-in endpoint rejects data
older than two minutes. An agent can read and retain the whole projected
file. This is data minimization, not revocation. A private temporary directory
under the host home holds the projection. Only its data subdirectory is
mounted read-only. Use a local runtime that supports home directory sharing.
An abrupt host exit may leave a .permit-* directory behind.

To wrap agents in a trusted shell, use the same flags with shell-init.
Review the generated functions before enabling them. Only enable --online
if the caller identity and inventory may be shared with the model provider
and other reachable services.

```sh
eval "$(./permit shell-init --online --profile diagnostics --account 123456789012 --region eu-central-1)"
```

## Run an agent

```sh
./permit run claude --version
./permit run codex --version
```

Sessions start offline with an empty working directory. To use a hosted model,
enable **unrestricted container networking** explicitly and sign in inside the
container. Login state and files disappear when the session exits. Host OAuth
sessions and local project files are intentionally unavailable.

```sh
./permit run --online claude
# or
./permit run --online codex
```

Try asking the agent to run `aws ecs describe-services --cluster demo --services api`,
explain what's unhealthy and distinguish evidence from speculation.

### Optional shell functions

Inspect the output first. In a fresh Bash or Zsh session with no existing aliases
or functions for these names, enable wrapping for that shell only.

```sh
./permit shell-init
eval "$(./permit shell-init)"
type claude codex
codex --version
# To opt into networking for both wrappers in this shell
eval "$(./permit shell-init --online)"
# To remove the wrappers
unset -f claude codex
```

Functions preserve individual arguments and fail if the runtime fails.
They are conveniences. Other shells, IDEs, absolute executable paths and
commands that bypass functions can still launch host agents.

## Bring a snapshot

Use a trusted, previously exported ECS DescribeServices JSON response containing
one service. Keep the file outside the repository. Review it before sharing.

```sh
./permit run --snapshot /path/to/response.json sh
```

Permit passes the cluster name, service name, counts, status and selected
deployment fields via the container environment. These are visible to the
agent and runtime, including in process arguments. No redaction is applied to
values. Other fields such as tags and event messages are excluded. The
snapshot is static. Verify freshness separately.

## Trust boundaries

- Use a trusted local runtime and image. Permit requests a non-root user,
  dropped capabilities, no new privileges and only the live data mount when requested. It passes
  dummy credentials to the CLI. Keep real credentials out of the session.
- The snapshot server runs alongside the agent. The agent can inspect the
  entire projected snapshot and change its own endpoint settings. This
  prototype limits information by omitting it before launch.
- Online mode can reach external and internal services accessible from the
  container, potentially including metadata services. It can transmit the
  snapshot to third parties. Use synthetic data for initial experiments.
- This is experimental. Do not rely on it for untrusted workloads or
  production authorization.

Run `go test ./...` and `go vet ./...` before contributing. Rebuild both
the launcher and image after editing Go sources. Licensed under MIT.
