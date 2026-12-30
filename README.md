# Permit

Let Claude Code and Codex work with AWS without giving them your login.

- **Reads run directly.** The agent uses the ordinary `aws` command. Recognized
  secrets in the answers are masked.
- **Changes wait for you.** Review one command, an ordered change set or an
  OpenTofu plan in your own terminal. You decide what runs.
- **The agent knows the rules.** Every session starts with what is possible, what
  needs you and how to ask. Each refusal names the next step.

Permit runs on macOS with AWS CLI v2.

## Start

```sh
brew install glutamate-dev/tap/permit
permit on
```

`permit on` shows what it adds before it does anything, and offers to connect an
AWS profile. A profile with a read-only role is best. Then open a new terminal and
use `claude` and `codex` as always. Restart sessions that were already running.

```text
You     Why is staging slow? Fix it if it's simple.
Agent   aws ecs describe-services ...
Agent   permit ask --reason "2 of 4 tasks stuck" -- aws ecs update-service ...
macOS   An agent is waiting for your approval. Run permit in a terminal.
You     permit                    shows the command, account and reason. Press y
Agent   gets the result, checks the service and reports back
```

To uninstall, run `permit off` first and then `brew uninstall permit`. Homebrew
does not remove what `permit on` added.

## Commands

| You | |
| --- | --- |
| `permit` | Answer what is waiting, or see the status |
| `permit log [DAYS]` | What agents read and what you approved |
| `permit on`, `permit off` | Add the protection, or remove all of it |

| Agents | |
| --- | --- |
| `aws ...` | Read AWS as usual |
| `permit guide` | What works right now, what needs you and what never works |
| `permit ask --reason WHY -- aws ...` | Ask for one command. Repeat `-- aws ...` for a change set |
| `permit ask --reason WHY -- edit-task ...` | Copy an ECS task definition with one change |
| `permit plan DIR --reason WHY` | Plan with OpenTofu and ask to apply it |
| `permit list` | See requests being prepared, waiting or running |
| `permit withdraw ID` | Retract a waiting request |
| `permit wait ID` | Wait for your answer |
| `permit undo ID [STEP] --reason WHY` | Ask to reverse confirmed, reversible changes |

## Review related changes once

The agent supplies each command in order. This example uses ARNs from AWS
reads to take a target group out of a route and then delete it.

```sh
permit ask --reason "Remove the old playout target group" \
  -- aws elbv2 modify-rule --rule-arn "$rule" \
     --actions "Type=forward,TargetGroupArn=$active" \
  -- aws elbv2 delete-target-group --target-group-arn "$old"
```

Permit checks the names and reads the current weights and target health before
asking you. A bad name stops the whole request and the agent gets the AWS
error with recognized secrets and caller identities masked.

```text
Remove the old playout target group · 2 steps
  Account    123456789012 · eu-central-1
  Profile    sre · role Operations

~  1  route /playout/*
      - ecs-playout-api                  0% · no targets
        ecs-playout-api-awsvpc         100% · 7 healthy
-  2  target group ecs-playout-api · no targets

  Permit cannot undo deletions.

1 to change, 1 to delete
Type delete 1 to approve  [p] pick  [d] details  [n] decline  [Enter] later
```

Press `d` to see exact commands and saved settings. Use `p` to pick step
numbers in order, for example `1,3-5`. You review the selection before
confirming. Deletions and access changes require the words and counts shown.
Skipped steps never run.

A set holds up to 32 changes in one profile and region. Ask separately for
stored content, settings changes and OpenTofu plans. All sessions share the
queue. Any of them can withdraw a waiting request. Once approved, the selection
is fixed and cannot be withdrawn or extended.

Permit runs the selected steps in order. A failure or unclear result stops
the set. **Earlier changes stay in place.** `permit wait ID` reports which
steps succeeded, failed, were skipped or never ran. A lost answer is unclear.
Read the resource before considering any further change. Permit only retries a
write when [ELB explicitly rejects a target group deletion as still in use](https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_DeleteTargetGroup.html).

### What Permit can check

| AWS change | Live comparison and readback | Undo |
| --- | --- | --- |
| ELBv2 rule or listener default action | Replace a single forward action. Use one JSON array for weighted groups | Restore the previous forward action if its groups still exist |
| ELBv2 rule or target group deletion | Show the route or group, then check it is gone | No |
| ECS `update-service` with `--desired-count` or `--task-definition`, or both | Compare service settings and check that ECS accepted the requested settings | Restore the previous count or revision |
| ECS `edit-task` | Check the source and verify the new revision | No. The source revision remains available |

These checks use ordinary allowed reads. A missing permission, incomplete
lookup or change to the reviewed state stops the operation. AWS can still
change between a check and a write. Traffic shares are configured weights.
ECS confirmation checks configuration. Check rollout health separately.
Other operations, including edits with extra settings, get an exact command
review without automatic comparison, confirmation or undo. Check their effects
with a read.

When `permit wait` offers undo, the agent can ask for one step or all eligible
steps in reverse order. Permit compares the live state with the confirmed
result and asks you to review the inverse. Undo can fail, trigger a deployment,
or leave side effects such as traffic changes and charges.

### Copy an ECS task definition

```sh
permit ask --reason "Deploy the patched gateway image" \
  -- edit-task gateway:41 --container web --image example/gateway:v2 \
  -- aws ecs update-service --cluster main --service gateway --task-definition @previous
```

Use `--env NAME=VALUE` in place of `--image IMAGE` to set one plain environment
variable. Never supply a secret or a masked placeholder. Permit copies the
other containers, settings and tags privately. The agent gets the new task
definition ARN. Omit the second step to register the revision without deploying.
Review the image source carefully. Once deployed, the image can read the
existing environment and [use the task's AWS role](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RegisterTaskDefinition.html).

`@previous` works only in the `--task-definition` option of an ECS service
update immediately after `edit-task`. The reviewer must select both steps to
deploy. Permit reads back the new definition and checks the full copy before
using that exact ARN. Undo restores the previous service revision and leaves
the new task definition registered.

## Change what agents may do

Tell the agent, for example "you may read logs from now on". It asks with one of
these, and you confirm it with `permit`. You can also run them yourself.

```sh
permit ask connect staging                    # read with one more AWS profile
permit ask allow "logs filter-log-events"     # read stored content without asking
permit ask deny "iam list-users"              # never run this
```

| Kind of command | |
| --- | --- |
| Reads of settings, status and metrics | Run directly |
| Reads of stored content, such as logs, table rows and messages | Need you, once or for good |
| Changes | Need you each time. Deleting and granting access need a typed word |
| Secrets, logins, `aws s3 cp` and other commands without a service operation | Never |

A request works once and expires after a day. The settings apply to every session.
Your AWS role is the real limit, since Permit cannot give more than it allows.

## OpenTofu

`permit plan` copies the directory, plans in a sandbox that reaches only AWS and
shows you the result. Applying plans again first and stops if anything differs
from what you saw. Agents never see the login or the state.

You approve each directory once, and again when its providers or state location
change. Run `tofu init` there yourself first. If your usual profile is read-only,
the agent can add `--apply-with PROFILE`.

## What protects you, and what does not

- `claude` starts inside a small macOS sandbox that hides `~/.aws` and Permit's own
  files. For Codex, `/etc/codex/requirements.toml` does the same. Git, `gh`,
  package managers and writes outside the project keep working.
- A background helper holds the AWS login. It checks the account and role before
  each use, and nothing runs if the history cannot be written.

**This stops a mistaken or misled agent.** It does not stop one that deliberately
plants code where you will run it, such as in your shell's startup files or in
Homebrew's folders. It also does not cover:

- Logins outside `~/.aws`, such as an `.env` file in a project
- `claude` started by its full path or by an app instead of your shell
- MCP servers of Codex, which run outside its sandbox
- Secrets in ordinary fields, which masking can miss
- What you run yourself. Your own `aws` commands are neither checked nor recorded

**Known limits**

- Codex cannot run inside a protected Claude session, and neither can Claude's own
  sandbox.
- Claude through Amazon Bedrock works only with a Bedrock API key.
- Commands that need the network in Codex use a feature that Codex still calls
  under development. If Codex removes it, such commands fail. The login stays hidden.
- macOS may ask before the helper reads a project in Documents or on the Desktop.

## Data

Everything is in `~/.permit/state`, readable only for you. The history keeps the
name of each read and approved commands with recognized secrets masked for
13 months. Requests, saved undo information and answers are deleted after a
week. The full copied ECS definition goes to the AWS CLI through stdin and
stays out of these files. `permit off` leaves the state folder for you to delete.

## Contributing

[AGENTS.md](AGENTS.md) has the rules and the source map. The
[Homebrew tap](https://github.com/glutamate-dev/homebrew-tap) has the release
steps. Licensed under MIT.
