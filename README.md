# Permit

Plan, check and audit AWS access for people and coding agents.

An agent in a Permit session uses the ordinary `aws` command. A separate host
process holds your login, checks each request, runs it and records it. Agents
propose changes, and you approve one exact plan in your own terminal.

**What works today, on macOS**

- [AWS reads](#what-agents-can-read) · Every AWS command that only reads, with
  recognized secrets masked. An identity check precedes each live service call.
  [Preview a request offline](#preview-an-aws-request-offline).
- [`aws` in any shell](#use-permit-for-aws-in-any-shell) · Record your own
  commands, confirm changes before they run and hold agents to their rules.
- [Approved ECS changes](#approved-ecs-changes) · Scale, restart or deploy
  services from one reviewed plan with readiness checks and rollback.
- [OpenTofu](#plan-and-apply-with-opentofu) · Agents plan lasting changes, you
  review and apply exactly what you saw.
- [Activity](#review-saved-activity) · See what was requested, decided,
  executed and returned, linked by request ID.
- [Reconcile](#reconcile-with-cloudtrail) · See who changed what in the account
  and how, from CloudTrail, including changes that bypassed Permit.
- [Shared rules](#share-an-aws-setup-draft) · Commit a `.permit.json` that can
  narrow access and never widen it.

**What comes next** is OpenTofu inside sessions and rules on planned changes. The
[roadmap](ROADMAP.md) has the order and the [design](DESIGN.md) the reasons.
The [architecture guide](ARCHITECTURE.md) maps commands to code.

**Before production use**, review the [trust boundary](#local-trust-boundary)
and restrict the AWS permissions of the login you delegate. Permit sees only
the requests that are sent to it.

## Install on macOS

Homebrew builds the latest commit on `main`. Use the Permit repository
itself as the tap and install the development build.

```sh
brew tap glutamate-dev/permit https://github.com/glutamate-dev/permit.git
brew install --HEAD glutamate-dev/permit/permit
```

To pick up new commits, run `brew upgrade --fetch-HEAD glutamate-dev/permit/permit`.
Homebrew handles Go at build time. Install AWS CLI v2 and the agent you use,
Codex or Claude Code.

To build from a checkout with Go 1.24+, run `go install .` and put your Go
bin directory on PATH. You can also run `go build .` and use `./permit`
in place of `permit` below.

**Upgrading from a build with Kubernetes, databases or Git.** Permit now covers
AWS only. Private state moved to `~/Library/Application Support/Permit/v2`.
Files under `v1` stay untouched and are ignored.

1. With your previous build, run `permit changes list --recoverable` and finish
   any open reviews and rollbacks.
2. Install this version and run `permit setup` again in each checkout.
3. Read [what the sandbox no longer blocks](#local-trust-boundary).

**Upgrading from a build with presets.** `ecs-diagnostics`, `aws-metadata` and
`aws-reads` are gone. Agents may run [every read](#what-agents-can-read).

- **Saved approvals pause and never widen by themselves.** Review the
  difference with `permit rules --diff`, then save again with `permit setup`.
- Finish open change reviews and rollbacks with the previous build first.
- Remove `"preset"` from `.permit.json`. A file that names one of the two
  narrower presets is refused.
- `--preset` and `permit policy` no longer exist. To limit agents to fewer
  services, restrict the IAM role.

## Choose what agents may do

Run `permit` in a checkout and press `p` for **Permissions**, or use the
command. Launch with `permit codex`, `permit claude` or `permit sh`.

```sh
permit access                           # show the switches for this checkout
permit access on changes.ecs            # asks first, or add --yes
permit access off aws.iam.list-roles    # any single read
permit access off aws.reads             # all reads except the identity check
permit access reset                     # AWS reads only
```

| Capability | Uses | Also switches on |
| --- | --- | --- |
| `aws` | The [AWS scope](#start-in-a-new-repository) of the checkout | |
| `changes.ecs` | [Change proposals](#approved-ecs-changes) for one ECS cluster | `aws` |

- **Running sessions follow at their next request**, in both directions. The
  agent gets a short notice. A request that is already authorized may finish.
- Switching `aws` off also switches proposals off.
- Without saved switches, a checkout with an AWS scope allows AWS reads only.
- Switches apply to the directory that holds them or the AWS scope, and to its
  subdirectories up to the repository root.
- Unreadable switches disable everything.
- A read that you switched off is listed until you switch it on again. Reads
  excluded by `.permit.json` stay locked.

Only the host can change switches. Inside a session `permit access` is refused
and the files are blocked. Explicit one-off scopes such as
`permit local --profile …` ignore switches and allow only those AWS reads.

## Review permissions

Three rules cover AWS. You can inspect them without a checkout, login or
provider calls.

```sh
permit rules --cluster staging
permit rules --cluster '*' --deny aws.iam.list-roles --json
```

| Rule | Allows |
| --- | --- |
| `aws.reads` | [Every command that only reads](#what-agents-can-read), with secrets masked |
| `aws.sts.get-caller-identity` | The verified account only, since the full answer can name a person |
| `aws.ecs.service-status` | Permit's own summary of an ECS cluster |

Two limits narrow them.

- **`--deny`** takes comma-separated rule IDs or single reads, such as
  `aws.rds.describe-db-snapshots`. Exclusions win, even for the steps of
  `aws ecs service-status`. Another command may return the same data.
- **`--cluster NAME`** holds ECS commands to one cluster. The caller has to name
  it. Permit refuses ECS commands that it cannot hold to a cluster, such as
  `describe-gateway`. Account-level ones, such as listing clusters and task
  definitions, stay available. Other services can still mention other clusters.

```sh
permit rules
permit rules --json
permit rules --diff
```

On the host, `permit rules` shows everything switched on for the checkout.
Inside a session, `rules` uses the broker's active permissions and rejects
scope overrides. Each entry includes a stable ID, revision, effect, limits and examples. The
JSON snapshot includes a digest for comparison with explanations and history.

The host saves the accepted rule definitions with each scope.
After a definition changes, `--diff` shows changes to the scope, exclusions
and rules, including old and new fields. Execution stays paused for that saved
selection until you accept the current definitions. Review the diff, then
use `permit setup` in the saved directory or repeat a complete `local --save`.
Change strategies are reviewed with each concrete plan. A changed strategy invalidates the
old plan for approval and recovery.

### Share an AWS setup draft

Commit a `.permit.json` in the repository root to give teammates the same
AWS read rules. For example, this project limits ECS to the staging cluster
and excludes the list of IAM roles.

```json
{
  "version": 1,
  "cluster": "staging",
  "deny": ["aws.iam.list-roles"]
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
| Narrower cluster limit or additional exclusions | Use the tighter rules automatically |
| Return to any selection within the approved maximum | Continue without a prompt |
| Different or wider cluster limit, or removal of an approved exclusion | Pause for host review |
| Missing, invalid or linked file | Stop until repaired |

Use `permit rules --project --diff` to compare the file with the approved
maximum and see whether approval is required (`requiresApproval` in JSON).
Use `permit setup --project` to accept a new maximum. Reapprove
a tighter file to make its restrictions permanent across branch switches.
Use `permit rules --diff` to review installed rule upgrades. Open sessions
follow changes to the file and the approval at their next request.

Version 1 requires `cluster` (one name, `"*"` for all or `"-"` for listing
only). The optional
`deny` array takes individual AWS rule IDs. Use one regular file of at most
16 KiB. Duplicate keys, unknown fields, credentials, profile selectors,
commands and includes are rejected. Keep secrets out of the file.

In a new checkout, interactive setup discovers the file in the current
directory. You can start directly with `permit codex`, `permit claude` or
`permit sh` and review it on first use. Existing standalone approvals
require `permit setup --project` to opt in. Subdirectory launches use the
file at the directory where you saved the project approval.
An unapproved nested file cannot take over. Explicit one-off scopes remain
independent. A full `local --save` replaces a project binding with a standalone scope. Trusted
operators can choose a different scope, so retain independent IAM controls.

The [native profiles](#local-trust-boundary) keep `.permit.json` readable
and deny writes at the launch directory and the nearest Git root, including
creation when absent. Existing intervening project files are protected too.
A symlink or additional hard link there prevents launch. Switch branches
that change these files outside the session. Other working copies, unmediated tools and processes
outside the sandbox need separate protection.

## AWS reads

Launch from the directory where you want the agent to work. Bare `permit`
opens the console on a terminal and prints help when piped. If this checkout
has no AWS scope, the console opens Permissions. Switch on AWS there to open
the saved scope picker or setup form. Esc leaves without granting access.

### Start in a new repository

From the checkout root, run `permit codex`, `permit claude` or `permit sh`.
In a terminal, these commands open Permissions if nothing is configured.
Press Space on what the agent needs, then `l` to start.
Use `permit setup` to configure the AWS scope without launching.

Without a [project file](#share-an-aws-setup-draft), you can **reuse a
standalone scope with one approval**.
Use ↑/↓ to review saved scopes. Check the directory, profile, account,
region, ECS limit and role ID. Press `r` to read the rules and
exclusions, then Esc to return. Press `y` to verify with STS. For a pinned
role, a match saves a copy for this directory. An account-only
scope requires a second confirmation of the identity and pins the role if
available. Press `n` for fresh setup or Esc to cancel from the reuse screen.

Suggestions come from standalone private settings, including scopes from
`local --save` and potentially deleted checkouts. Identical scopes appear
once. Saving a copy keeps checkouts independent. Later edits to one copy
do not update or revoke the others. No checkout receives access automatically.

### Configure a new scope

1. Choose an IAM role that can only read, together with your AWS administrator.
   AWS's managed `ViewOnlyAccess` policy covers lists and basic settings.
   `ReadOnlyAccess` also reads stored data, which Permit refuses to pass on.
   **The role decides what a request can reach.** Permit's limits come on top.
2. Install AWS CLI v2 at `/opt/homebrew/bin/aws` or `/usr/local/bin/aws`.
   Sign in to a trusted named profile outside Permit. Independently confirm
   the intended 12-digit account and role.
3. Open setup as described above. Permit scans `~/.aws/config` and
   opens a profile picker if it finds several options. A single profile
   fills the form automatically. Check the suggested account and region,
   enter any missing values and choose an optional ECS cluster. Leave
   the cluster empty for **any cluster in the selected region**. Enter a
   name to pin cluster-specific calls, or `-` for listing only. Existing
   listing-only settings reopen as `-`.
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

The private settings file in `~/Library/Application Support/Permit/v2` is keyed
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
  --cluster staging --deny aws.iam.list-roles
permit local --show
permit doctor
```

### What agents can read

An agent can run any AWS command that only reads settings or status, and gets
the full response with recognized secrets masked.

Permit carries a list of every AWS CLI command and what it does. A command is
a read only if AWS's published access level and its name both say so, or if a
[reviewed exception](internal/aws/commands/overrides.txt) does.

| Command | Example | For an agent |
| --- | --- | --- |
| Reads settings or status | `rds describe-db-snapshots` | Runs, secrets masked |
| Returns stored content or personal data | `s3api get-object`, `logs tail` | Refused |
| Returns something that grants access | `ssm get-parameter`, `sts assume-role` | Refused |
| Changes, deletes or grants access | `rds modify-db-instance` | Refused |
| Unknown to this version of Permit | A newer service | Refused as a change |

- **Masking lowers the risk and does not remove it.** It hides the fields that
  AWS marks as sensitive, environment variables, user data, names such as
  `password` or `token`, and common key formats. A secret in an ordinary
  description or tag can still reach the agent and its model provider.
- Step Functions definitions are shown although AWS marks them as sensitive as
  a whole. Permit masks only the secrets that it recognizes in them.
- Names stay visible, such as those of environment variables. `_permitMasked`
  lists the affected fields.
- Use full option names. Permit refuses shortened ones, `file://` values and
  options that change the login, region or server.
- A response holds up to 1,000 items unless you pass `--max-items`. Continue
  with `--starting-token` when `_permitTruncated` is set.
- Waiters and `aws s3 ls` are refused. Repeat the describe command, or use
  `aws s3api list-objects-v2`.
- History records the command and its outcome. For 71 common reads it also keeps
  the names of the resources, such as a service or function. `permit explain`
  lists those fields for a command. Other options and results stay out.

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
You can also supply `--deny` before `aws`.
Options **after** `aws` belong to the request. This example tests a
production read against a staging pin.

```sh
permit explain --account 123456789012 --region eu-central-1 --cluster staging \
  aws ecs list-services --cluster production
```

```text
DENY [scope] · ecs list-services · aws.reads v2 · built-in
aws.ecs.cluster · ECS cluster outside session scope
Scope · hypothetical · account …9012 · eu-central-1 · ECS staging
Effective policy 2522932f885866eae956ff09eb5de556870d86fa624cd57637fb3afb4f3228b0
Next · check_rules
Offline preview · no provider calls · live checks still required
```

The JSON result includes `decision`, `code`, `rule`, `revision`, `source`,
`condition`, `reason`, `next` and a recognized `action` or `unknown`.
A compiled request also identifies the relevant scope and `policyDigest`.

| Decision | Code | Exit | Next step |
| --- | --- | --- | --- |
| `allow` | `allow` | 0 | Run it. Live checks still apply. |
| `review` | `review` | 0 | Propose the plan for live checks and separate host approval. |
| `invalid` | `usage` | 2 | Correct the syntax of the same read. |
| `deny` | `scope` or `policy` | 3 | Stop this request. Continue unrelated work. |

Permit checks local `--query` and `--output` syntax before the broker rules.
A preview makes no provider calls, saves no settings, submits no proposal
and adds no event to activity history. A missing scope or unavailable
session stops the preview.

### Preview a change proposal

Pass the proposal on stdin. The switches of the checkout apply.

```sh
printf 'ecs api desired=3\necs worker desired=0\n' |
  permit explain --json changes propose
```

The preview reports the rollout and recovery revisions, host approval and
zero-count requirements. Only live inspection can determine whether restoring
the previous count would return a target to zero.

### Use Permit for `aws` in any shell

Outside a session, a wrapper can stand in front of the AWS CLI. Look at what
it prints, then add the second line to your `~/.zshrc` or `~/.bashrc`.

```sh
permit shell-init --aws
eval "$(permit shell-init --aws)"
```

It puts a private folder with an `aws` link first on PATH. Scripts and agents
that you start from that shell inherit it. Remove the line to stop using it.

| Who runs `aws` | What happens |
| --- | --- |
| You, reading or signing in | Runs unchanged with your own login and is recorded |
| You, changing something | Permit shows the command and asks first |
| You, deleting or granting access | You type the operation's name to continue |
| A coding agent | The rules of this checkout apply, as in a session |
| A script without a terminal | Treated like an agent |

```text
Permit · aws rds delete-db-instance deletes something

  aws rds delete-db-instance --db-instance-identifier demo
  profile "staging" · region "eu-central-1"

Type delete-db-instance to continue:
```

- **This is a guardrail and not a lock.** An agent with your login can call the
  real AWS CLI by its full path, use an SDK or hide its marker. CloudTrail
  still shows such changes. Use a [session](#aws-reads) or a separate IAM role
  to prevent them.
- Permit recognizes an agent by the environment variables that the AWS CLI
  also uses, such as `CLAUDECODE`. An agent without one counts as you if it has
  a terminal.
- An agent in a checkout without `permit setup` cannot use `aws` at all.
- An unattended script, such as a cron job, can call `/opt/homebrew/bin/aws`
  directly.
- `permit status` lists your commands under *Terminal*, one entry per folder
  and day. It shows the operation and whether it succeeded, never options,
  results or the account.
- If Permit cannot write its history, changes stop. Your reads still run.
- `permit reconcile` does not yet connect your confirmed changes with
  CloudTrail. They appear as AWS CLI changes.
- Commands that this version does not know, including your own CLI aliases, ask
  for a confirmation. The CLI's prompt mode is switched off.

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
| `p` | Permissions. Space switches, Enter shows the rules, `s` edits the AWS scope |
| `l` | Launch an agent or Zsh. Exit the child to resume the console |
| `a` then `h` | Review up to 200 in-memory events, then open saved sessions |
| `t` / `r` in saved sessions | Toggle individual events or totals / refresh |
| `r` in the read list or scope review | Inspect effective rules, examples and exclusions |
| `s` | Edit AWS settings |
| `?` / Esc / `q` | Help, back or quit |

Use a terminal at least 52 columns by 16 rows. Wider terminals show the
options of a read beside the list. Type `/` to search the more than 8,000 reads. Use ← and → to edit, Home and End
to jump, and Ctrl-U to clear an input. Esc
cancels a pending console read. Set `NO_COLOR=1` for monochrome.

### Start a session

Use the launcher in the console or run one of these commands directly.

```sh
permit local codex "Use aws to inspect the ECS deployment counts"
permit local claude
permit local sh
```

The launcher prepends a temporary directory to PATH with `aws` and `permit`
executables pointing to Permit. Both agents get its absolute path for shells
that reset PATH. Exit stops the broker. Ordinary sessions outside Permit are unchanged.
Respect agent approval prompts. No permissions are auto-approved by Permit.

- `aws help` lists the services, `aws ecs help` the reads of one service and
  `aws ecs describe-services help` the options. The host enforces the current
  access on every read.
- The session proxy applies `--query` (JMESPath) and `--output json|text`
  locally **after** masking. Text is intended for simple scalar and
  tabular selections. The console editor and `permit inspect` return JSON. Use
  the shell for queries and pipes.
- More pages can cost time and money. `_permitTruncated` flags recognized
  continuation markers and `_permitMasked` lists masked fields. Text and query
  output also warn on stderr. Missing resources never prove absence.
- The Permit extension `aws ecs service-status --cluster NAME` describes up to
  100 services in batches of ten and reports missing counts under `unknown`.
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

Without a cluster limit, AWS uses the cluster named `default` if you omit
`--cluster`. With a limit, always name the cluster. Permit then also stops ARNs
from another account, region or cluster.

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

Each private file in `~/Library/Application Support/Permit/v2/history`
records the launcher, safe directory basename, provider, public scope,
effective rule references and policy digest. The broker syncs its decision
before dispatch and the outcome before releasing data. A read counts once
even when it needs multiple identity checks or service calls. The event view
identifies the calls separately. Partial results, incomplete files and
missing outcomes are visible. An `access changed` event records the new rules
before the first decision under them. An interrupted write needs a live check.

**Resource names can be sensitive.** The detailed view distinguishes
approved request targets from names returned in projected data. It can show
an ECS service or a queue name. For a batched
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
host reviews.

Activity events exclude prompts, raw arguments, arbitrary result values,
task versions, reviewer feedback and credentials. A
[private recovery record](#manual-rollback) alongside the journal contains
the approved plan including versions. Setup, doctor, reconcile, previews and
client-side formatting are outside this record.

Recording failures stop protected work. When opening a session, Permit
prunes closed files older than 30 days or beyond a 1 GiB history budget,
oldest first. Active files can exceed this budget. History stays on this
Mac and has no independent integrity guarantee.

### Reconcile with CloudTrail

```sh
permit reconcile
permit reconcile --since 30d --focus
permit reconcile --pipeline deploy-role,ci-user
permit reconcile --profile audit --account 123456789012 --region eu-central-1
permit reconcile --json
```

Run this in your own terminal. It reads the changes that CloudTrail recorded
in the account and sorts them.

| Group | Meaning |
| --- | --- |
| Changed directly | A coding agent, the console, the AWS CLI or an SDK |
| Changed by pipelines | GitLab or GitHub logins, and roles named with `--pipeline` |
| Changed by infrastructure code | OpenTofu, Terraform or CloudFormation |
| Changed by AWS services and workloads | Automation inside the account |
| Planned in Permit | Fits an approved change set in this Mac's history |
| Sent by Permit, not in this history | Another Mac, or history that is gone |
| MISSING | AWS accepted it from Permit, but CloudTrail has no record |
| Not checked | Too recent, or outside the covered regions and times |

The default is the last 7 days in the checkout's region and `us-east-1`, where
AWS records IAM changes. The limit is 90 days. The login needs
`cloudtrail:LookupEvents`. The
command checks the account first and changes nothing. If a region is cut
short or fails, the report says what it covers and the command exits with an
error.

**Use `--focus` for a busy account or a long period.** AWS allows two lookups
per second for each region, so 10,000 changes take about two minutes, and one
report reads at most 20,000 per region. Automation alone can record that many
in a day. `--focus` looks up about 200 operations by name instead, up to 5,000
events each. They cover deployments, networking, data stores, access and
keys. [The list](internal/trail/focus.go) is a selection, so a focused report
cannot show that nothing else changed.

**What the report cannot show**

- Origins come from the user agent, which the caller controls. They describe
  ordinary use and do not stop someone from hiding. The AWS CLI names ten
  coding agents. An agent that calls an SDK looks like any other script.
- A planned change is a *likely* match by service, cluster, region and time.
- Only the listed regions are covered. Data events, such as writes to S3
  objects, are not included.
- CloudTrail can deliver events late, so Permit waits 20 minutes before it
  calls a change missing. Its own history covers 30 days.

Permit recognizes a pipeline that logs in with an identity token from
gitlab.com or GitHub Actions. For any other pipeline, name its IAM role or user
with `--pipeline`. Console use, marked agents and OpenTofu keep their own group
even under that role.

Names of people, roles and resources appear in the output. Request parameters,
IP addresses and access keys are dropped while reading. Sign-ins, logins of
your app's own users and reads that AWS marks as changes are only counted. The report is not
saved, and the lookup itself is not part of Permit's history.

### Local trust boundary

Sessions start without an STS check. If your AWS login expires,
you can keep working and sign in again on the host without restarting the
agent. The host constructs AWS CLI arguments from the allowlist and checks
STS before each live service call. STS and the service CLI run separately. Trust the installed CLI, profile, credential helpers, history
settings and stability of the host environment. Host responses can contain
sensitive fields such as Lambda environment variables and ECS task definitions.
Only share data that your agent and model provider may see.

**Every session has the same protection**, whatever is switched on, because
sandbox rules cannot change after launch. The launcher strips AWS environment
settings. The sandbox blocks the AWS directory and known credential symlinks,
Permit settings and the host AWS programs. In a standard checkout Git hooks
and `.git/config` are read-only, because your own Git commands would run them
outside the sandbox later. Codex uses a temporary workspace-write permission
profile with shell network and escalation disabled. Zsh uses macOS
`sandbox-exec` with network access denied. Claude uses the same file
restrictions and retains network access for the model. The sandbox does not
turn an arbitrary AWS SDK into a mediated client.

**Other credentials are not protected.** Earlier builds also blocked SSH and
GPG keys, `gh`, kubeconfig and database password files because Permit offered
a replacement for each. It no longer does, so an agent can read those files
and their environment variables like any other program you start. Claude also
has network access and could use them. Any of them that leads to AWS, such as
an SSH key for a host with an AWS role, is a way around Permit.

Claude and Zsh can write only to the launch directory, temporary directories,
`~/Library/Caches`, `~/.cache`, `~/.npm` and `~/go/pkg`. Claude can also write
its own state in `~/.claude` (or `CLAUDE_CONFIG_DIR`) and `~/.claude.json`.
`/opt/homebrew`, `/usr/local` and the Permit binary stay read-only because
the host runs code from them outside the sandbox. Launching apps, sending
Apple events and creating launchd jobs are denied. Permit refuses to start in
your home directory, its parents or those tool directories. As a result,
these fail inside a session.

- `brew install`, global tool installs and agent self-updates
- Hook installers such as husky, and `git config` changes in the checkout
- Network access from Codex and Zsh shells, including `git push` and `gh`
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
PERMIT_TEST_NATIVE=1 go test -race -count=1 -run '^TestNative' ./internal/broker/...
```

The OpenTofu tests need `tofu` installed. Set `PERMIT_TEST_AWS_PROVIDER` to a
`.terraform/providers` directory to include the AWS provider.

This runs deterministic
shell probes under the launchers' sandbox policies using synthetic files and
the real proxy. It checks Git worktree access, workspace edits, SQLite and
offline npm scripts when available, and HTTP to a local test server.
It also tries to change host code, swap protected directories
and launch a background app or launchd job outside the sandbox. It does not
start a hosted conversation or call AWS.

## Plan and apply with OpenTofu

An agent edits `.tf` files and plans. You review and apply. This works in an
ordinary macOS shell, not inside `permit codex`, `claude` or `sh` yet.

```sh
tofu init                                              # once, with your login
permit plan infra/staging --reason "Queue backlog"     # you or an agent
permit apply pl-abcdefghijklmnop --profile deploy      # only you
```

Permit uses the saved AWS scope of the checkout. `--profile` picks another role
of the same account, so planning can stay read-only.

**You approve each directory once.** The first `permit plan` by a person shows
the state location, the workspace and the providers. If any of them or the lock
file changes later, agents are refused until you approve it again. State can be
in S3 or in a `.tfstate` file inside the checkout.

**What you apply is what you reviewed.** Permit plans from a private copy, so
later edits do not count. `permit apply` plans again and stops if a single value
differs. A plan works once and for one day. Destroying asks you to type
`destroy` and the number of resources.

**OpenTofu runs in a sandbox**, because its configuration can come from an agent.

| It can | It cannot |
| --- | --- |
| Read its private copy and the approved providers | Read your files, `~/.aws` or other parts of the checkout |
| Run the providers in the approved lock file | Run other programs, such as `local-exec` or an `external` data source |
| Reach AWS over HTTPS | Reach other hosts, download modules or providers |

**An agent sees less than you do.** It gets the resources, actions and changed
fields, but values only if its own files set them. OpenTofu's secret marks are
easy to remove in a configuration, so Permit does not rely on them. Errors are
reduced to the file, line and AWS error code. You see all values, with
recognized secrets masked.

**What this does not cover**

- Configuration runs with the login you give it. It can read whatever that role
  can read, and could send it to someone else's S3 bucket. **Plan with a role
  that cannot read secrets.**
- Outside a session an agent could call `tofu` itself. A separate role for
  changes prevents that.
- A failed apply can leave some changes done. Permit says so and does not roll
  back.
- If a profile uses long-lived access keys, OpenTofu gets those keys.
- `profile` in a provider block fails, because the sandbox hides `~/.aws`.
- Copies of plans wait in Permit's private directory for up to a day. They hold
  your configuration, not the raw plan.
- One log group was created and deleted in a real account. Everything else,
  including state in S3, was tested with a local stand-in for AWS.

## Approved ECS changes

Proposals are off until you switch them on. The proxy always refuses direct
writes such as `aws ecs update-service`. The host broker performs approved
writes using your existing login. **Approval starts real changes.**

### Switch on proposals

The checkout needs a [saved AWS scope](#start-in-a-new-repository) with a
pinned assumed role that permits the specific cluster,
`ecs describe-services` and `ecs describe-task-definition`. With an
all-clusters scope, name the one cluster that proposals may change.
Listing-only access cannot be used.

```sh
permit access on changes.ecs --cluster staging
permit codex
```

Each plan still needs your separate approval. Switching proposals off cancels
pending sets. **A set that already started finishes**, including its rollback,
because stopping midway could leave a partial rollout. Changing the AWS scope
still stops it.

### Propose from inside the session

```sh
permit changes scope
permit changes propose <<'EOF'
ecs worker desired=4 task=worker:17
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
  to 100. **Zero stops every task.**
- To deploy, select an active task revision of the same family with unchanged
  task and execution roles. Permit supports active replica services with a
  single primary deployment and the ECS rolling controller.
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
such as `scale-to-zero ecs worker`. This also applies when automatic recovery
could take a service back to zero.
An empty, incomplete or incorrect confirmation leaves the whole set pending.

Review the artifacts independently. New code can use the workload's existing
permissions and secrets. Tags can move, including on restart. A task revision
replaces the full definition. Permit shows container images and flags other
changed fields while hiding their values. Check the actual commands, secret
access, resource requests and costs before approving.

### What Permit verifies

Approval has no fixed expiry. It covers one exact plan in the original
live session. Permit checks every target before the first write and
rechecks each one just before its turn. The AWS scope, identity, current
version and task count must still match the review. A degraded workload can be repaired. Changes in readiness alone
do not invalidate the plan.

**After each accepted write**, including a restore, Permit reads the target
again. It waits for the exact change and provider readiness before sending
the next write.

| Target | Before dispatch | Required after dispatch |
| --- | --- | --- |
| ECS service | Same service incarnation, primary deployment, configuration, task definition and desired count. [UpdateService](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_UpdateService.html) has no conditional update, so concurrent changes can race the last check. | Exact configuration and primary deployment returned by the update. A restart or new revision must create a new primary. [Only that deployment remains](https://docs.aws.amazon.com/cli/latest/reference/ecs/wait/services-stable.html), running equals desired, no tasks are pending and the rollout is complete when ECS reports a state. |

Permit checks immediately and then every five seconds for up to 12 minutes
per write. A timeout stops the set for manual verification. The workload may still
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

Permit recognizes a failed rollout when the matching
[primary deployment](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_Deployment.html)
reports `FAILED`. A stale status, a slow rollout or an unfamiliar
provider response cannot authorize automatic recovery.

Permit restores previous counts and task definition revisions. Restarting containers, lost traffic, external side effects
and charges cannot be undone. A combined scale and restart can restore
only the count. An image tag in a restored revision can run different code if the
tag moved.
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

The rollback command checks the original workspace, current scope, identity
and live targets. It shows the eligible changes and any skipped targets
before asking for a fresh `rollback` code. A restore to zero also needs a
separate `scale-to-zero` confirmation per target. Press Enter to cancel.
Permit rechecks the eligible targets after confirmation and verifies each
restore before continuing. A previously uncertain write can be restored only if
the target now matches the expected effect. This match cannot prove who
made the change. Verify the actual incident before confirming.

Recovery checks the service identity, desired count, task definition and
deployment identity where known. The same ECS concurrency limitation applies.
No command can restore a changed or replaced target by force.

The [local trust boundary](#local-trust-boundary) applies. Pending reviews
and decisions live in the protected Permit directory. They are removed at
completion or normal exit. New sessions prune abandoned reviews
after an interruption. Before writing, Permit keeps the approved plan
privately beside its session journal for up to 30 days, subject to the 1 GiB
history budget. It includes the workspace, AWS scope, previous and
requested counts and versions, and state fingerprints. It excludes credentials,
task definitions, environment values and reviewer feedback. A stored plan cannot
restart execution or authorize recovery by itself. Permit syncs the decision
and each dispatch to the journal before writing. Recording failures stop execution.

Restrict the host login independently. Review `ecs:DescribeServices`, `ecs:UpdateService`, `ecs:DescribeTaskDefinition`
for revisions and any required `iam:PassRole` on specific roles. See the
[AWS service permissions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ecs.html).
Permit does not grant IAM permissions.

## Contributing

Run `go test ./...` and `go vet ./...` before contributing. See
[AGENTS.md](AGENTS.md) for the working rules. Licensed under MIT.
