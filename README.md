# Permit

Run Codex, Claude Code or Zsh on macOS with scoped reads and optional
change proposals. A separate host process uses your login, checks each
request and returns limited results. One session covers everything you
[switch on](#choose-what-agents-may-do), and you can change that while it runs.

- [Approved change sets](#approved-change-sets-on-macos) · Review one ordered
  plan for Kubernetes Deployments and ECS services while the agent keeps working.
- [Git](#git-on-macos) · Let an agent push approved branches of one repository.
  The host creates and signs the commits.
- [Kubernetes](#kubernetes-on-macos) · Inspect workloads and opt into bounded
  container logs in one namespace using an existing kubectl context.
- [MySQL](#mysql-reads-on-macos) and [Redshift](#redshift-analytics-on-macos) ·
  Run ad hoc SELECTs on approved tables or views and columns.
- [AWS](#local-aws-reads-on-macos) · Use the `aws` proxy for selected metadata
  reads with an identity check before each live service call.
  [Preview a request offline](#preview-an-aws-request-offline) before setup.

Share [AWS read rules](#share-an-aws-setup-draft) with a checked-in
`.permit.json`. Use [`permit rules`](#review-permissions) to see available operations,
[`permit explain`](#preview-other-providers) to check one request and
[`permit status --events`](#review-saved-activity) to follow what happened.
The [architecture guide](ARCHITECTURE.md) maps those commands to the code.

No tool server, shell startup edits, repository hooks or persistent agent
configuration are required.

**Before production use**, review the [trust boundary](#local-trust-boundary)
and independently restrict the permissions of the login you delegate.
Permit cannot guarantee isolation from other credentials or privileged tools.

## Install on macOS

Homebrew builds the latest commit on `main`. Use the Permit repository
itself as the tap and install the development build.

```sh
brew tap glutamate-dev/permit https://github.com/glutamate-dev/permit.git
brew install --HEAD glutamate-dev/permit/permit
```

To pick up new commits, run `brew upgrade --fetch-HEAD glutamate-dev/permit/permit`.
Homebrew handles Go at build time. Install kubectl for Kubernetes, AWS CLI
v2 for AWS or databases, Git for pushes, and the corresponding
agent for Codex or Claude Code.

To build from a checkout with Go 1.24+, run `go install .` and put your Go
bin directory on PATH. You can also run `go build .` and use `./permit`
in place of `permit` below.

**Development reset.** This version reads private state under
`~/Library/Application Support/Permit/v1`. Older prototype scopes, grants,
history and recovery files stay untouched and are ignored. Finish outstanding
reviews and recoveries with the original build before switching. Run setup
again and recreate any named grants you still want.

## Choose what agents may do

Run `permit` in a checkout and press `p` for **Permissions**, or use the
command. Launch with `permit codex`, `permit claude` or `permit sh`.

```sh
permit access                       # show the switches for this checkout
permit access on kube git           # capabilities, with what they need
permit access on kube.logs          # asks first, or add --yes
permit access off aws.ecs.list-tasks git.push   # individual rules
permit access reset                 # AWS reads only
```

| Capability | Uses | Also switches on |
| --- | --- | --- |
| `aws` | The [AWS scope](#start-in-a-new-repository) of the checkout | |
| `kube`, `kube.logs` | A [Kubernetes grant](#kubernetes-on-macos) | `kube` for logs |
| `mysql`, `redshift` | A [MySQL](#mysql-reads-on-macos) or [Redshift](#redshift-analytics-on-macos) grant | |
| `git` | A [Git grant](#git-on-macos) of this checkout. `git.fetch` and `git.push` are separate rules | |
| `changes.kube`, `changes.ecs` | [Change proposals](#approved-change-sets-on-macos) on the grant or scope above | `kube` or `aws` |

- **Running sessions follow at their next request**, in both directions. The
  agent gets a short notice. A request that is already authorized may finish.
- One usable grant is selected automatically. With several, use `--grant NAME`
  or pick one in the console. If there is none, the console opens a form.
- Switching a capability off also switches off what depends on it.
- Without saved switches, a checkout with an AWS scope allows AWS reads only.
- Switches apply to the directory that holds them or the AWS scope, and to its
  subdirectories up to the repository root.
- A grant that you revoke and save again must be switched on again. A stale
  grant disables only its own provider. Unreadable switches disable everything.
- An AWS rule outside `ecs-diagnostics` can be switched on by itself. Permit
  then saves the broader preset and leaves its other rules off. Rules
  excluded by `.permit.json` stay locked.

**Combining access adds risk.** An agent that can read logs or database rows
and also push code could publish what it read. Claude Code keeps network access
in every session. Permit warns about both combinations and does not block them.

Only the host can change switches. Inside a session `permit access` is refused
and the files are blocked. Explicit one-off scopes such as
`permit local --profile …` ignore switches and allow only those AWS reads.

The former `run` commands of `kubectl`, `mysql`, `redshift`, `git` and `changes`
print the replacement. Older builds cannot read history written by this
version. Existing scopes, grants, history and recovery records keep working.

## Review permissions

You can inspect a built-in preset without a checkout, login or provider calls.

```sh
permit rules --preset ecs-diagnostics --cluster staging
permit rules --preset aws-metadata --deny aws.iam.list-roles --json
```

The default **`ecs-diagnostics`** includes identity, cluster, service, task,
task definition and container instance reads for ECS diagnosis. The broader
**`aws-metadata`** adds account-wide and global inventory. Use Ctrl-R in
setup to switch presets. A cluster pin limits cluster-specific ECS operations.
Account-level operations such as listing clusters remain separate.

Use `--deny` with comma-separated rule IDs on an explicit AWS selection.
Exclusions win, even for the steps of `aws ecs service-status`. Disabling
either `aws.ecs.list-services` or `aws.ecs.describe-services` removes that
summary too. Disabling the public STS read leaves the host identity check in
place. Unknown presets, duplicate exclusions and unknown IDs are refused.

```sh
permit rules
permit rules --json
permit rules --diff
permit rules --grant web kubectl
permit rules --diff --grant reporting redshift
```

On the host, `permit rules` shows everything switched on for the checkout. Use `--grant NAME` with
`kubectl`, `mysql`, `redshift` or `git` for a named grant. Inside any mediated session, `rules`
uses the broker's active permissions and rejects scope overrides. Each
entry includes a stable ID, revision, effect, limits and examples. The
JSON snapshot includes a digest for comparison with explanations and history.

The host saves the accepted rule definitions with each scope and grant.
After a definition changes, `--diff` shows changes to the scope, exclusions
and rules, including old and new fields. Execution stays paused for that saved
selection until you accept the current definitions. Review the diff, then
use `permit setup` in the saved directory or repeat a complete `local --save`.
For a named grant, revoke it and save a replacement. Change strategies
are reviewed with each concrete plan. A changed strategy invalidates the
old plan for approval and recovery.

### Share an AWS setup draft

Commit a `.permit.json` in the repository root to give teammates the same
AWS read rules. For example, this project allows staging diagnostics while
disabling the task listing operation.

```json
{
  "version": 1,
  "preset": "ecs-diagnostics",
  "cluster": "staging",
  "deny": ["aws.ecs.list-tasks"]
}
```

On the host, run these commands from the directory containing the file.

```sh
permit rules --project          # offline, also accepts --json
permit setup --project          # choose a local identity and approve once
permit rules                    # check the effective checkout scope
permit codex                    # or permit claude or permit sh
```

Setup shows any changes from this directory's previous approval. Press Esc
to leave the diff, choose a profile, verify the account and region, then
press Enter to review. Press `r` for the rules and exclusions. Verify with
STS and confirm the identity to save. The private approval sets the maximum
access for this directory. The file alone grants nothing.

| Change after approval | Next checkout launch |
| --- | --- |
| Whitespace, key order or reordered exclusions | Continue without a prompt |
| Narrower preset, narrower cluster limit or additional exclusions | Use the tighter rules automatically |
| Return to any selection within the approved maximum | Continue without a prompt |
| Broader preset, different pinned cluster or removal of an approved exclusion | Pause for host review |
| Missing, invalid or linked file | Stop until repaired |

Use `permit rules --project --diff` to compare the file with the approved
maximum and see whether approval is required (`requiresApproval` in JSON).
Use `permit setup --project` to accept a new maximum. Reapprove
a tighter file to make its restrictions permanent across branch switches.
Use `permit rules --diff` to review installed rule upgrades. Open sessions
follow changes to the file and the approval at their next request.

Version 1 requires `preset` (`ecs-diagnostics` or `aws-metadata`) and
`cluster` (one name, `"*"` for all or `"-"` for listing only). The optional
`deny` array takes individual AWS rule IDs. Use one regular file of at most
16 KiB. Duplicate keys, unknown fields, credentials, profile selectors,
commands and includes are rejected. Keep secrets out of the file.

In a new checkout, interactive setup discovers the file in the current
directory. You can start directly with `permit codex`, `permit claude` or
`permit sh` and review it on first use. Existing standalone approvals
require `permit setup --project` to opt in. Subdirectory launches use the
file at the directory where you saved the project approval.
An unapproved nested file cannot take over. Explicit one-off scopes
and named grants remain independent. A full
`local --save` replaces a project binding with a standalone scope. Trusted
operators can choose a different scope, so retain independent IAM controls.

The [native profiles](#local-trust-boundary) keep `.permit.json` readable
and deny writes at the launch directory and the nearest Git root, including
creation when absent. Existing intervening project files are protected too.
A symlink or additional hard link there prevents launch. Switch branches
that change these files outside the session. [Brokered Git](#git-on-macos)
also checks commits. Other working copies, unmediated tools and processes
outside the sandbox need separate protection.

## Local AWS reads on macOS

Launch from the directory where you want the agent to work. Bare `permit`
opens the console on a terminal and prints help when piped. If this checkout
has no AWS scope, the console opens Permissions. Switch on AWS there to open
the saved scope picker or setup form. Esc leaves without granting access.

### Start in a new repository

From the checkout root, run `permit codex`, `permit claude` or `permit sh`.
In a terminal, these commands open Permissions if nothing is configured.
Press Space on what the agent needs, then `l` to start. AWS is optional.
Use `permit setup` to configure the AWS scope without launching.

Without a [project file](#share-an-aws-setup-draft), you can **reuse a
standalone scope with one approval**.
Use ↑/↓ to review saved scopes. Check the directory, profile, account,
region, ECS limit, preset and role ID. Press `r` to read the rules and
exclusions, then Esc to return. Press `y` to verify with STS. For a pinned
role, a match saves a copy for this directory. An account-only
scope requires a second confirmation of the identity and pins the role if
available. Press `n` for fresh setup or Esc to cancel from the reuse screen.

Suggestions come from standalone private settings, including scopes from
`local --save` and potentially deleted checkouts. Identical scopes appear
once. Saving a copy keeps checkouts independent. Later edits to one copy
do not update or revoke the others. No checkout receives access automatically.

### Configure a new scope

1. Review the intended permissions with your AWS administrator. Run
   `permit policy --region eu-central-1` to print a JSON **allow policy
   template**. Supply the same `--preset`, `--cluster` and `--deny` options
   as your intended scope. This offline command defaults to ECS diagnostics
   and never opens a saved checkout. The template uses `Resource: "*"`,
   restricts regional actions by requested region and groups global actions
   separately when selected. Remove unnecessary actions. The template cannot
   revoke other grants or impose Permit's field projection, ECS pin or result limits.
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
   listing-only settings reopen as `-`. Use Ctrl-R to switch presets.
   This setting does not restrict other services or account-level ECS reads.
4. Review the scope, press `y` to check STS, then review the returned identity
   and press `y` to save. For an assumed role, Permit pins its unique role ID
   across refreshed sessions. Other identities get an account-only warning.
   A successful check does not verify IAM permissions.
5. Run `permit doctor` to check local programs, denial rules and STS identity.
   Missing optional launchers are informational. Try a filtered live read
   with `permit inspect ecs list-clusters` before launching an agent.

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

The private settings file in `~/Library/Application Support/Permit/v1` is keyed
by physical directory. It contains the scope and optional role ID. No keys,
tokens or role session names are saved. Setup always edits the current
directory. Launchers, the console, `doctor`, `inspect` and `local --show`
use the nearest saved scope up to and including the first directory with a
`.git` entry. Lookup stops before the home directory or filesystem root.
Nested repositories and linked worktrees can reuse a scope after approval. A subdirectory
launch keeps that subdirectory as the workspace.

For noninteractive configuration, `local --save` validates the syntax and
writes settings without calling AWS. Supply `--role-id` with the expected
assumed-role ID (the portion of STS UserId before the colon) to pin it.
Omitting this flag replaces any previous role pin with account-only checks.
Supply all scope flags before a launcher without `--save` for one run.
Partial flags never inherit saved values. Omitting `--cluster` on a new save
or explicit one-off scope enables all clusters. Use `--cluster -` for
listing only.

```sh
permit local --save --profile diagnostics --account 123456789012 --region eu-central-1 \
  --cluster staging --preset ecs-diagnostics --deny aws.ecs.describe-tasks
permit local --show
permit doctor
```

### Preview an AWS request offline

Put `permit explain` before an `aws` request to see which rule decides it.
On the host, Permit uses the saved switches and scope. Inside a session the
local broker uses its current access, including any one-off settings. Use `--json` for agent feedback.

```sh
permit explain aws ecs list-services --cluster staging
permit explain --json aws ecs describe-services --cluster staging --services api
```

To try a hypothetical scope before setup, supply both `--account` and
`--region` **before** `aws` on the host. An optional `--cluster` there
limits the scope. Omit it for all clusters or use `-` for listing only.
You can also supply `--preset` and `--deny` before `aws`.
Options **after** `aws` belong to the request. This example tests a
production read against a staging pin.

```sh
permit explain --account 123456789012 --region eu-central-1 --cluster staging \
  aws ecs list-services --cluster production
```

```text
DENY [scope] · ecs list-services · aws.ecs.list-services v1 · built-in
aws.ecs.cluster · ECS cluster outside session scope
Scope · hypothetical · account …9012 · eu-central-1 · ECS staging · ecs-diagnostics
Effective policy 2522932f885866eae956ff09eb5de556870d86fa624cd57637fb3afb4f3228b0
Next · check_rules
Offline preview · no provider calls · live checks still required
```

The JSON result includes `decision`, `code`, `rule`, `revision`, `source`,
`condition`, `reason`, `next` and a recognized `action` or `unknown`.
A compiled request also identifies the relevant scope and `policyDigest`.

| Decision | Code | Exit | Next step |
| --- | --- | --- | --- |
| `allow` | `allow` | 0 | Review the possible AWS actions and selected fields. Live checks still apply. |
| `review` | `review` | 0 | Propose the plan for live checks and separate host approval. |
| `invalid` | `usage` | 2 | Correct the syntax of the same read. |
| `deny` | `scope` or `policy` | 3 | Stop this request. Continue unrelated work. |

Permit checks local `--query` and `--output` syntax before the broker rules.
The field list describes what can reach the client before that formatting.
A preview makes no provider calls, saves no settings, submits no proposal
and adds no event to activity history. A missing scope or unavailable
session stops the preview.

### Preview other providers

The switches of the checkout apply. Add `--grant NAME` on the host to preview
one saved grant instead. Pass SQL and change proposals on stdin.

```sh
permit explain --grant web kubectl get deployments
permit explain --grant site git push origin agent/docs
echo 'SELECT count(*) FROM orders' | permit explain --grant shop mysql query
echo 'SELECT count(*) FROM reports.orders' | permit explain --grant reporting redshift query
printf 'kube api replicas=3\necs worker desired=0\n' |
  permit explain --json changes propose
```

Git preview checks the selected remote and destination branch. Pushes still
need live repository, commit and fast-forward checks. A change preview
reports the rollout and recovery revisions, host approval and zero-count
requirements. Only live inspection can determine whether restoring the
previous count would return a target to zero.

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

The functions route every invocation in that shell through Permit.
Bare interactive launches open Permissions when nothing is configured. Noninteractive
launches and calls with tasks or options still require prior setup. Cancellation,
invalid settings and launch failures stop without starting a bare agent. Plain
`--version` and `--help` use the sandbox without AWS or a saved scope.
Use `unset -f codex claude` to remove the functions from the current shell.
Direct executable paths, `command codex`, IDEs and other shells can still
launch agents outside Permit.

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
| `p` | Permissions. Space switches, Enter shows the rules, `g` picks a grant, `s` edits the AWS scope |
| `l` | Launch an agent or Zsh. Exit the child to resume the console |
| `a` then `h` | Review up to 200 in-memory events, then open saved sessions |
| `t` / `r` in saved sessions | Toggle individual events or totals / refresh |
| `r` in the read list or scope review | Inspect effective rules, examples and exclusions |
| `s` | Edit AWS settings. Ctrl-R switches the preset on the form |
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

The launcher prepends a temporary directory to PATH with `aws`, `kubectl`,
`git` and `permit` executables pointing to Permit. Both agents get its absolute path for shells that reset
PATH. Exit stops the broker. Ordinary sessions outside Permit are unchanged.
Respect agent approval prompts. No permissions are auto-approved by Permit.

- `aws help`, `aws ecs help` and `aws ecs describe-services help` show the
  syntax and fields of the reads that are switched on. The host enforces the
  current access on every read.
- The full `aws-metadata` catalog covers 72 operations including ECS, EKS, EC2 networking, load balancers,
  RDS, CloudFormation, Lambda and S3 bucket inventory. Use one value per
  option except `ecs describe-services --services`, which accepts 1–10
  space-separated values. Both `--name value` and `--name=value` work for
  single values. Matching `--region`, `--no-cli-pager` and JSON output are supported.
  Writes, credentials, object contents, log events, endpoint overrides and
  unknown options are denied. See [the AWS definitions](internal/aws) for exact coverage.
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
- To browse the catalog outside a session without calling AWS, run
  `permit aws help`.

The session accepts short ECS names and matching cluster and cluster-qualified
service ARNs. In a Permit shell, use an approved cluster with at least one
service. Replace `staging` with its name or ARN.

```sh
cluster=staging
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
permit status --json
permit status --request rq-abcdefghijklmnopqrst --json
```

The default view summarizes whole sessions with activity in the last
24 hours, newest first. Times are UTC. Use `--events` to find the
host-generated `rq-…` ID and replace the example above. `--request ID`
searches retained history unless you specify `--since`. It includes just
that request and its linked events. In the console press `a`, then `h`,
then `t` to see events.

Each private file in `~/Library/Application Support/Permit/v1/history`
records the launcher, safe directory basename, provider, public scope,
effective rule references and policy digest. The broker syncs its decision
before dispatch and the outcome before releasing data. A read counts once
even when it needs multiple identity checks or service calls. The event view
identifies the calls separately. Partial results, incomplete files and
missing outcomes are visible. An `access changed` event records the new rules
before the first decision under them. An interrupted write needs a live check.

**Resource names can be sensitive.** The detailed view distinguishes
approved request targets from names returned in projected data. It can show
an ECS service, a queue name, a namespace and pod, the container selected
for logs, an approved database relation or Git branches. For a batched
read, compare the targeted names with the names returned. A resource name
establishes what the broker requested or returned. It cannot establish
which results an agent used.
An unsupported name format can be omitted. Denied requests retain a known
action or `unknown` and the reason, without rejected arguments.

A change proposal links the request to its `cs-…` set, plan digest, strategy
revisions, ordered targets, requested counts, per-target zero confirmations,
approval, readiness and any recovery. A `submitted` outcome acknowledges
submission. Follow the subsequent change events for the final state.
Repeated proposals (`existing`) and session status queries include the
original request ID in `changeRequest`. Use `permit status --request ID`
to compare the plan digest and any later manual recovery digest with the
host reviews. Git pushes record branch, commit hash and count, or
`unchanged` when the remote was already current.

Activity events exclude prompts, raw arguments, SQL, log lines, arbitrary
result values, image versions, reviewer feedback and credentials. A
[private recovery record](#manual-rollback) alongside the journal contains
the approved plan including versions. Setup, doctor, previews, client-side
formatting and transcript imports are outside this record.

Recording failures stop protected work. When opening a session, Permit
prunes closed files older than 30 days or beyond a 1 GiB history budget,
oldest first. Active files can exceed this budget. History stays on this
Mac and has no independent integrity guarantee.

### Local trust boundary

Sessions start without an STS check. If your AWS login expires,
you can keep working and sign in again on the host without restarting the
agent. The host constructs AWS CLI arguments from the allowlist and checks
STS before each live service call. STS and the service CLI run separately. Trust the installed CLI, profile, credential helpers, history
settings and stability of the host environment. Host responses can contain
sensitive fields such as Lambda environment variables and ECS task definitions.
Only share approved metadata with your agent and model provider.

**Every session has the same protection**, whatever is switched on, because
sandbox rules cannot change after launch. The launcher strips AWS, Kubernetes,
database, Git and SSH environment settings. The sandbox blocks the AWS directory
and known credential symlinks, `~/.kube` and the files of saved Kubernetes
grants, `~/.ssh`, `~/.gnupg`, `~/.config/gh`, stored Git credentials, known
database password files, Permit settings and the host AWS and kubectl programs.
In a standard checkout Git hooks and `.git/config` are read-only. A Kubernetes
grant with new files outside those locations needs a new session. Codex uses a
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
- `gh`, direct pushes over SSH, and hook installers such as husky. Switch on
  `git` to push through the host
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
PERMIT_TEST_NATIVE=1 go test -race -count=1 -run '^TestNative' ./internal/broker
```

This runs deterministic
shell probes under the launchers' sandbox policies using synthetic files and
the real proxy. It checks Git worktree access, workspace edits, SQLite and
offline npm scripts when available, and HTTP to a local test server.
It also tries to change host code, swap protected directories
and launch a background app or launchd job outside the sandbox. It does not
start a hosted conversation or call AWS.

See the [design](DESIGN.md), [roadmap](ROADMAP.md) and [local observer](#inspect-a-session-locally).

## Approved change sets on macOS

Proposals are off until you switch them on. The proxies always refuse direct writes such
as `kubectl patch` and `aws ecs update-service`. The host broker performs
approved writes using your existing login. **Approval starts real changes.**

### Switch on proposals

Choose either platform or both. Reuse a [Kubernetes grant](#kubernetes-on-macos)
and a [saved AWS scope](#start-in-a-new-repository) as needed. For ECS, the
checkout must have a pinned assumed role and permit the specific cluster,
`ecs describe-services` and `ecs describe-task-definition`.
With an all-clusters scope, name the one cluster that proposals may change.
Listing-only access cannot be used.
Replace the example names with yours.

```sh
permit access on changes.kube changes.ecs --cluster staging
permit codex
```

Each plan still needs your separate approval. Switching proposals off cancels
pending sets. **A set that already started finishes**, including its rollback,
because stopping midway could leave a partial rollout. Revoking the
Kubernetes grant or changing the AWS scope still stops it.

### Propose from inside the session

```sh
permit changes scope
permit changes propose <<'EOF'
kube api replicas=3 image:web=registry.example.com/shop/web:v42
ecs worker desired=4 task=worker:17
kube events restart
ecs scheduler restart
EOF
```

Permit reads current state and returns a pending ID without waiting for
approval. The agent can continue other work and check `permit changes status ID`
for JSON results, rollback outcomes and reviewer feedback. Permit sends a
short notice on stderr with the agent's next broker response. A status
request for the same ID returns the result directly. An idle agent receives
no injected prompts. Keep the session open. Closing it cancels pending proposals.

- Use 1–8 distinct targets in application order, one per line. Each line
  can scale, restart, deploy a version, or combine a count with either
  rollout action. Omit unchanged counts and versions. Counts range from 0
  to 100. **Zero stops every replica or task.**
- For Kubernetes, name an existing container and keep its image repository.
  Supply a version tag other than `latest` or use `@sha256:…` to pin content.
  For ECS, select an active revision of the same family with unchanged task
  and execution roles. Permit supports active replica services with a single
  primary deployment and the ECS rolling controller.
- Use `permit changes help` for the grammar. Each session allows four
  outstanding sets and 32 sets total. A duplicate normally returns the
  existing receipt. A revision, stale plan or pre-write failure
  needs a fresh proposal and review.

### Review in a separate host terminal

Use your trusted Permit installation outside the agent session. Replace
`ID` with the full `cs-…` value from the list.

```sh
permit changes list
permit changes show ID
permit changes review ID
permit changes status ID
```

Check the request ID, rule and strategy revisions, effective policy digest,
workspace, session, identities, target order, counts, versions,
warnings and **automatic rollback plan**. The interactive review shows the
plan again. Type the displayed
`approve` code to approve the **entire set once**, `reject` with optional
feedback to decline, or `revise` followed by instructions for a new plan.
Press Enter to defer. Feedback goes to the agent and may reach its model
provider. Keep it free of secrets.

**Scaling to zero needs a separate confirmation for each target.** After
the approval code, type the exact phrase shown for each affected target,
such as `scale-to-zero kube api` or `scale-to-zero ecs worker`. This also
applies when automatic recovery could take a workload back to zero.
An empty, incomplete or incorrect confirmation leaves the whole set pending.

Review the artifacts independently. New code can use the workload's existing
permissions and secrets. Tags can move, including on restart. A task revision
replaces the full definition. Permit shows container images and flags other
changed fields while hiding their values. Check the actual commands, secret
access, resource requests and costs before approving.

### What Permit verifies

Approval has no fixed expiry. It covers one exact plan in the original
live session. Permit checks every target before the first write and
rechecks each one just before its turn. The grant or AWS scope, identity,
current version and requested replica or task count must still match the
review. A degraded workload can be repaired. Changes in readiness alone
do not invalidate the plan.

**After each accepted write**, including a restore, Permit reads the target
again. It waits for the exact change and provider readiness before sending
the next write.

| Target | Before dispatch | Required after dispatch |
| --- | --- | --- |
| Kubernetes Deployment | Same UID, generation, images and replica count. The [JSON Patch](https://kubernetes.io/docs/reference/using-api/api-concepts/#updates-to-existing-resources) tests the UID and latest resource version atomically. | Expected generation, configuration and restart marker if requested. The [controller](https://kubernetes.io/docs/reference/kubernetes-api/apps/deployment-v1/) has observed that generation. Total, updated, ready and available replicas equal the target count, with none reported unavailable or terminating. |
| ECS service | Same service incarnation, primary deployment, configuration, task definition and desired count. [UpdateService](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_UpdateService.html) has no conditional update, so concurrent changes can race the last check. | Exact configuration and primary deployment returned by the update. A restart or new revision must create a new primary. [Only that deployment remains](https://docs.aws.amazon.com/cli/latest/reference/ecs/wait/services-stable.html), running equals desired, no tasks are pending and the rollout is complete when ECS reports a state. |

Permit checks immediately and then every five seconds for up to 12 minutes
per write. This gives Kubernetes time to report its default 600-second
[progress deadline](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/#progress-deadline-seconds).
A timeout stops the set for manual verification. The workload may still
converge. After readiness passes, Permit moves on without continuous monitoring.
Check application behavior independently, especially with a target count
of zero. The count and target limits do not predict cost or availability.

### Automatic rollback

**One approval covers the forward plan and the displayed recovery steps.**
The set is not atomic. Permit never automatically retries a write. It stops
the forward plan at the first failure.

| What happened | What Permit does |
| --- | --- |
| A provider explicitly rejects a write or the next target is stale | Attempts to restore earlier confirmed changes in reverse order. |
| The exact rollout reports failure | Rechecks the failure, restores the failed target when safe, then restores earlier verified changes in reverse order. |
| A write times out, the result is unclear or readback differs from the accepted change | Sends no further writes. Leaves the set in place for manual verification. |
| An earlier target has changed, access is unavailable or the inverse exceeds the limits | Skips that target and reports incomplete recovery. |
| A recovery write has an uncertain result or fails readiness verification | Stops further recovery writes immediately. |
| The session exits or recording fails | Stops execution. Check the history for outstanding writes. |
| The application fails after readiness passed | Check live state and review a manual rollback. |

Permit recognizes a [Kubernetes failure](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/#failed-deployment)
when the observed generation matches and `Progressing=False` reports
`ProgressDeadlineExceeded` or `ReplicaSetCreateError`. On ECS the matching
[primary deployment](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_Deployment.html)
must report `FAILED`. A stale status, a slow rollout or an unfamiliar
provider response cannot authorize automatic recovery.

Permit restores previous counts, image references and task definition
revisions. Restarting containers, lost traffic, external side effects
and charges cannot be undone. A combined scale and restart can restore
only the count. Restoring a tag can run different code if the tag moved.
Recovery can trigger a new rollout and can itself fail.

The agent's status includes the forward state and a separate `rollback`
field for each affected step. `verifying` and `checking_restore` mean that
the provider accepted the write and Permit is checking readiness.
`applied` and `rolled_back` indicate that verification passed.
`rollout_failed` preserves the reason for a recovery. Review `partial`
and `unconfirmed` results before taking further action. A server error
alone does not establish a rejection. Permit recognizes selected explicit
denials and treats unfamiliar CLI diagnostics as uncertain.

### Manual rollback

Use a trusted host terminal during or after the original session. The
offline list shows sets with outstanding, potentially reversible writes.

```sh
permit changes list --recoverable
permit changes status ID
permit changes rollback ID
```

The rollback command checks the original workspace, current grants, identity
and live targets. It shows the eligible changes and any skipped targets
before asking for a fresh `rollback` code. A restore to zero also needs a
separate `scale-to-zero` confirmation per target. Press Enter to cancel.
Permit rechecks the eligible targets after confirmation and verifies each
restore before continuing. A previously uncertain write can be restored only if
the target now matches the expected effect. This match cannot prove who
made the change. Verify the actual incident before confirming.

Kubernetes recovery checks the Deployment UID, generation and expected
configuration, then tests the latest resource version in the patch. ECS
recovery checks the service identity, desired count, task definition and
deployment identity where known. The same ECS concurrency limitation applies.
No command can restore a changed or replaced target by force.

The [local trust boundary](#local-trust-boundary) applies. Pending reviews
and decisions live in the protected Permit directory. They are removed at
completion or normal exit. New sessions prune abandoned reviews
after an interruption. Before writing, Permit keeps the approved plan
privately beside its session journal for up to 30 days, subject to the 1 GiB
history budget. It includes the workspace, grant or AWS scope, previous and
requested counts and versions, and state fingerprints. It excludes credentials,
raw manifests, environment values and reviewer feedback. A stored plan cannot
restart execution or authorize recovery by itself. Permit syncs the decision
and each dispatch to the journal before writing. Recording failures stop execution.

Restrict the host login independently. For Kubernetes, allow API discovery
and `get` and `patch` on intended `apps` Deployments. For ECS, review
`ecs:DescribeServices`, `ecs:UpdateService`, `ecs:DescribeTaskDefinition`
for revisions and any required `iam:PassRole` on specific roles. See the
[AWS service permissions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ecs.html).
The `permit policy` template stays read-only. Permit does not grant IAM or
Kubernetes permissions.

## Git on macOS

Save a grant for one repository and the branches an agent may push. **The
grant pre-approves eligible fast-forward pushes to those branches.** Your
Git login and signing key stay on the host.

Run these commands from the root of the checkout. Review the printed URL,
identity and key, because an earlier session could have edited `.git/config`.

```sh
permit git save site --branch 'agent/*'
permit access on git
permit claude
```

Repeat `--branch` for up to eight names or `prefix/*` patterns. Use `--remote`
for a remote other than `origin`. Saving copies the remote's branches to a
private mirror, which also checks your login. Use `permit git list`, `show`
and `revoke` to manage grants. Revoking also deletes the mirror.

### Work in the session

```sh
git scope
git switch -c agent/fix-typo
git commit -am "Fix typo"
git push -u origin HEAD
git pull --rebase origin main
```

- **Local commands** such as `add`, `commit`, `diff` and `rebase` run in the
  sandbox, including the checkout's hooks. Commit without signing.
- **`fetch`, `pull` and `push`** go through the host. Fetch updates every
  branch and no tags. Pull fast-forwards unless you add `--rebase`.
- **On push** the host recreates each new commit with its files, message,
  parents and author date, adds your identity and signs it if `commit.gpgSign`
  was enabled when you saved the grant. **Commit hashes change.** Your local
  branch moves to the new hashes. Rebase other local branches built on the
  old ones.

Permit blocks force pushes, deletions, tags, other remotes and branches, and
new commits by another author. A push can add up to 100 commits and 64 MiB.
The host checks every new commit against its parents and an existing branch
against its previous tip. A change to `.permit.json` at any depth, including
case variants, stops the push before signing. Publish project policy changes
outside Permit. **Upgrading from git.push v1** requires reviewing the diff
and recreating the Git grant for v2.
Each push is sent once. If the reply is lost, Permit reads the remote branch
back. An `unconfirmed` result means you should run `git fetch` and check
before pushing again.

### Before you delegate pushes

- **Pushed code can start CI jobs with access to repository secrets.** Prefer
  `agent/*` to `main`, and use branch protection on the server.
- **Your signature covers code the agent wrote.** It shows that the push came
  through your host, not that you reviewed it.
- The host never runs Git in the checkout after saving. It imports commits
  as bundles with object checks and uses your global Git and SSH settings.
  Settings such as `core.sshCommand` in the checkout do not apply. Git hooks
  are disabled on the host, including your own `pre-push` hooks.
- SSH and GPG cannot prompt in the terminal. Unlock keys in an agent first.
  Graphical GPG prompts and hosted remotes have not been tested yet.
- The sandbox blocks `~/.ssh`, `~/.gnupg`, `~/.config/gh`, `~/.netrc`, stored
  Git credentials, the SSH agent and the macOS keychain helper for Git. `gh`
  is unavailable. Claude keeps network and keychain access, so review the
  [local trust boundary](#local-trust-boundary) for other credentials.
- In a standard checkout Codex can write to `.git`. For every launcher, hooks,
  config and submodule data in `.git` stay read-only because your own Git
  commands could run programs named there.
- Linked worktrees as the launch directory, submodule pushes and Git LFS are
  unsupported.

## Kubernetes on macOS

Save a named grant once, then switch it on in any checkout. Each grant pins
one existing kubeconfig context and one namespace. Kubernetes access
works independently of `permit setup`. To use your current context, omit
`--context` when saving. Check the context printed by Permit.

```sh
permit kubectl save web --context staging --namespace shop
permit kubectl list
permit kubectl show web
permit access on kube
permit sh
```

In the session, use the `kubectl` proxy or `permit kubectl`.

```sh
kubectl scope
kubectl help
kubectl get deployments
kubectl get pods -n shop
kubectl describe pod/api-1
```

Use `get` for a list or a named object, and `describe` for a named object.
Supported resources are pods, deployments, replica sets, daemon sets,
stateful sets, jobs and cron jobs. Both commands return filtered JSON with
names, workload controllers, container names, replica counts, readiness,
restarts, timestamps and selected failure reasons when available.
They omit raw manifests, images, environment
variables, annotations, addresses, events and free-form status messages.
Lists contain up to 100 objects. Check `_permitTruncated` before drawing
conclusions about the whole namespace. The proxy blocks writes, Secrets,
ConfigMaps, exec, port forwarding, arbitrary API paths and context changes.

### Opt into container logs

**Logs can contain secrets, personal data and untrusted instructions.**
`kube.logs` allows the agent and its model provider to see unredacted excerpts
from **any container in the namespace** that your login can read. The grant
must be saved with `--logs`, as the console form does. The switch stays off
until you confirm it.

```sh
permit kubectl save web-logs --context staging --namespace shop --logs
permit access on kube --grant web-logs
permit access on kube.logs
```

Inside a session, specify a pod and optionally a container. Use
`--previous` to inspect the preceding instance of a restarted container.

```sh
kubectl logs api-1 -c web --tail=30 --since=5m
kubectl logs api-1 -c web --previous
```

The default is 50 lines from the last 15 minutes. Each request is limited
to 100 lines, one hour and 16 KiB of log content. The host requests these
limits from the API and checks the byte and line caps again locally.
Results are JSON with a `lines` array and a conservative `_permitTruncated`
flag. Streaming and multi-pod reads are blocked. Repeated reads can return
more data over time. There is no cumulative session budget.

### Context and access checks

- Use a [trusted kubeconfig](https://kubernetes.io/docs/concepts/configuration/organize-cluster-access-kubeconfig/)
  and trusted kubectl at `/opt/homebrew/bin/kubectl` or `/usr/local/bin/kubectl`.
  Permit uses `~/.kube/config` or the absolute paths in `KUBECONFIG` at
  save time. Keep these files and referenced keys outside the workspace.
  Use verified HTTPS and a named user. File-based bearer tokens,
  legacy auth providers and exec plugins requiring interactive input
  are unsupported. Configured [credential helpers](https://kubernetes.io/docs/reference/access-authn-authz/authentication/#client-go-credential-plugins)
  can run code on the host. Review their arguments, environment and sources
  of credentials. The host uses a clean environment with a fixed PATH
  including Homebrew and system binaries. Put any required profile selection
  in the trusted context. Shell exports such as `AWS_PROFILE` are cleared.
- Saving checks the local configuration. The first read tests connectivity,
  login and [Kubernetes RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/).
  Prefer independent namespace limits with `get` and `list` on the intended
  workloads and `get` on `pods/log` only if needed. Permit changes no RBAC rules.
- Permit saves the context name, file locations, namespace, log permission
  and a fingerprint of the selected configuration. The host rechecks
  the fingerprint and uses the verified configuration in memory for each
  read. Switching the default context leaves the grant unchanged.
  Changes to the saved context, including static token or certificate
  rotation, require a new grant. A credential helper can refresh its login
  without changing the configuration. Permit cannot pin the identity a
  helper returns.
- The sandbox blocks the selected kubeconfig, referenced certificate and
  key files, `~/.kube` and known kubectl binaries. Review the
  [local trust boundary](#local-trust-boundary) for other credential
  stores, helper caches, network access and alternate tools. Only requests
  sent through Permit are mediated.
- On the host, use `permit status --events` to review activity and
  `permit kubectl revoke web-logs` to stop new reads. Permit history includes
  approved namespace, pod and selected container names. It excludes log lines
  and raw arguments. An authorized request can
  finish after revocation, and data already shared stays with the recipient.

## MySQL reads on macOS

Use your existing AWS login to delegate ad hoc SELECTs on **RDS for MySQL**
or **Aurora MySQL**. Permit runs the query on the Mac and sends JSON to
the agent. The Mac needs AWS CLI v2 and direct network access to the
database, including any required VPN. No MySQL client installation or
password file is required.

### Create a MySQL grant

From a checkout with the intended [AWS profile and pinned role](#configure-a-new-scope),
check `permit local --show`. Replace the example names and pick one target.

```sh
# RDS for MySQL
permit mysql save support --instance shop-read --database app --db-user analyst \
  --table orders=id,status,created_at,amount

# Aurora MySQL
permit mysql save reporting --cluster shop --database app --db-user analyst \
  --table orders=id,status,created_at,amount --table products=id,category
```

Each `--table` approves columns for both selection and filtering. Use simple
lowercase names for the database, tables and columns. Supply the actual
case-sensitive IAM database username. **All rows visible to this database
user in the approved columns can reach the agent and its model provider.**
Use a view restricted to the intended rows if necessary. Review the view's
definition and any functions it invokes. Permit pins relation names, so
replacing or editing a relation can change what it exposes.

### Query from a session

From any checkout, inspect a saved grant, switch it on and try it with Zsh.

```sh
permit mysql list
permit mysql show support
permit access on mysql --grant support
permit sh
```

Inside the session, list the approved columns and send SQL on stdin.

```sh
permit mysql scope
echo 'SELECT id, status FROM orders WHERE id = 42' | permit mysql query

permit mysql query <<'SQL'
SELECT status, count(*) AS orders, sum(amount) AS total
FROM app.orders
WHERE created_at >= '2026-01-01' AND status IN ('paid', 'shipped')
GROUP BY status
ORDER BY total DESC
LIMIT 20
SQL
exit
```

Start an agent with `permit codex` or `permit claude`. Other checkouts do not
inherit the switch. Use `permit status --events` for decisions and outcomes.

Run `permit mysql revoke support` on the host to block subsequent requests
in all sessions using this grant. Already authorized queries may finish.
To edit a grant, revoke it, save a new one and switch it on again.
Checkout edits do not change saved grants. Revocation does not change
AWS or MySQL privileges or recall data already returned.

### MySQL access and limits

- Enable IAM database authentication and use an existing database user
  with independently restricted SELECT permissions. The role needs
  `rds:DescribeDBInstances` for an instance or `rds:DescribeDBClusters` for
  a cluster, plus `rds-db:connect` for the specific resource ID and user.
  See the [RDS IAM policy](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.IAMPolicy.html)
  and [Aurora IAM policy](https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/UsingWithRDS.IAMDBAuth.IAMPolicy.html).
  Saving checks identity, engine, endpoint and IAM authentication status.
  The first query tests connectivity, database login and SQL permissions.
- Each query rechecks the grant, AWS identity and resource ID. The host
  generates a fresh [IAM token](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.Connecting.AWSCLI.html)
  and connects over TLS with hostname verification and the bundled
  [Amazon RDS root CAs](https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem).
  Only standard commercial AWS regional endpoints are supported. Aurora
  uses the [reader endpoint](https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Aurora.Endpoints.Reader.html),
  which can reach the primary if there are no replicas. Replica reads may lag.
- Use one table or view per SELECT, optionally qualified with the approved
  database. Use named columns, DISTINCT, AS, count(*), count, min, max,
  sum, avg and date(column). WHERE supports comparisons to simple quoted
  ASCII strings, decimal numbers and booleans, IN with up to 100 literals,
  LIKE and IS [NOT] NULL joined by AND. GROUP BY and ORDER BY accept
  output names and positions. The host rebuilds the statement and rejects
  unsupported syntax including SELECT *, joins, comments, subqueries,
  file operations, writes and multiple statements.
- Each query runs in a read-only transaction with a 10-second
  [SELECT timeout](https://dev.mysql.com/doc/refman/8.4/en/optimizer-hints.html)
  and a 20-second client deadline for the database operation. Maximums
  are 4 KiB and 512 tokens of SQL, 32 output columns, 100 returned rows
  and 256 KiB of JSON. Values are strings or null. Without an explicit
  LIMIT, Permit checks for an extra row and sets `_permitTruncated` if present.
  These bounds do not limit cumulative disclosure, query count or scan cost.
- The [local trust boundary](#local-trust-boundary) applies. All sessions
  strip common database environment variables and protect known local files
  including `~/.my.cnf`, `~/.mylogin.cnf`, `~/.mysql_history` and `~/.mysqlsh`.
  Check for alternative credentials, workspace secrets and other integrations.
  Permit history retains approved relation names and excludes SQL, returned values and tokens. SQL and results
  pass through temporary session files. Agent transcripts, shell history,
  CLI history and server logs may retain sensitive information.

## Redshift analytics on macOS

Use a named grant for ad hoc queries on a **provisioned Redshift cluster**.
The host connects directly with temporary IAM database credentials. You
need AWS CLI v2 and network access from the Mac to the cluster, including
any necessary VPN. The agent needs neither a database password nor psql.

### Save once and use from any checkout

From a checkout with the intended [AWS profile and pinned role](#configure-a-new-scope),
review `permit local --show`. Replace the example names below. Only approve
relations and columns whose contents may be shared with the agent and its
model provider.

```sh
permit redshift save sales --cluster warehouse --database analytics \
  --view reports.orders=ordered_at,country,amount
permit redshift show sales
permit access on redshift --grant sales
permit sh
```

Inside that shell, try a query and exit.

```sh
permit redshift scope
permit redshift query <<'SQL'
SELECT date_trunc('month', ordered_at) AS month, country, sum(amount) AS revenue
FROM reports.orders
WHERE ordered_at >= '2026-01-01'
GROUP BY month, country
ORDER BY revenue DESC
LIMIT 20
SQL
exit
```

Back on the host, start the agent with `permit codex` or `permit claude`. Run `permit redshift list`
to find grants and `permit status --events` to review broker activity.
A grant snapshots the AWS profile name, account, role ID and region independently
of later checkout edits. It also pins the cluster namespace, database, optional
database user, relations and columns. No passwords are saved in the grant.
It lives in the same private Permit directory as checkout settings.

Use `permit redshift revoke sales` on the host to block subsequent requests,
including in running sessions. Already authorized queries may finish. Revoking
a grant cannot recall returned data or change AWS or database privileges.
To change a grant, revoke it, save a new one and switch it on again.

### Choosing access

- The AWS profile needs `redshift:DescribeClusters` and
  [GetClusterCredentialsWithIAM](https://docs.aws.amazon.com/redshift/latest/APIReference/API_GetClusterCredentialsWithIAM.html)
  for IAM-mapped users. If you already specify a database user when requesting
  temporary credentials, add `--db-user analyst` to `save`. That selects
  [GetClusterCredentials](https://docs.aws.amazon.com/redshift/latest/APIReference/API_GetClusterCredentials.html)
  with user creation disabled. The AWS metadata policy template omits these
  credential actions. No IAM or database permissions are changed by Permit.
- Saving verifies STS and cluster identity. The first query tests database
  connectivity and SQL permissions. Each query rechecks the grant, AWS identity
  and cluster, requests a 15-minute login and opens a fresh TLS connection with
  hostname verification. Standard commercial AWS regional cluster endpoints
  are supported. Serverless, custom endpoints and the Data API are outside
  this implementation.
- Repeat `--view schema.name=column,other` for up to 16 relations. Use simple
  lowercase names. Grant names start with a letter and may include digits,
  underscores and hyphens. The broker matches relation names. It cannot verify
  that an object is a view or that its definition stayed safe. Prefer curated
  views with independently limited database permissions. Any approved column
  can be read directly. Enforce row restrictions and masking in Redshift.
  Review view definitions, functions and external data sources before granting access.

### Supported queries and limits

The host parses a restricted SELECT grammar and constructs a new statement.
Select up to 32 named columns or expressions from one approved `schema.view`.
Use DISTINCT, AS, count(*), count, min, max, sum, avg and date_trunc with
hour, day, week, month, quarter or year. WHERE supports AND, IS [NOT] NULL
and comparisons with positive numbers, zero, booleans and simple single-quoted
ASCII strings. GROUP BY and ORDER BY accept output names or positions.
Joins, subqueries, comments, arbitrary functions, SELECT *, writes and multiple
statements are denied. SQL input is limited to 4 KiB and 512 tokens.

Results contain column names and rows of strings or JSON null. An explicit
LIMIT must be 1–100. Without it, Permit fetches at most 101 rows and flags
an omitted row with `_permitTruncated`. Results over 256 KiB are rejected.
Queries run in a [read-only transaction](https://docs.aws.amazon.com/redshift/latest/dg/r_BEGIN.html)
with a [30-second statement timeout](https://docs.aws.amazon.com/redshift/latest/dg/r_statement_timeout.html).
Row and time limits do not bound total cost, scanned data or cumulative
disclosure across queries. Use warehouse-side controls as well.

The [local trust boundary](#local-trust-boundary) applies. All sessions
also strip common PostgreSQL and database environment variables and protect
`~/.pgpass`, `~/.pg_service.conf` and `~/.postgresql`. Check for alternate
credentials, workspace secrets and other integrations. SQL and rows pass
through temporary session files. Permit records the approved relation name
and excludes SQL and rows from activity history.
Shell history, AWS CLI history, database logs and agent transcripts may
retain sensitive data. Disable CLI history and protocol debugging before use.

## Inspect a session locally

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

## Contributing

Run `go test ./...` and `go vet ./...` before contributing. Licensed under MIT.
