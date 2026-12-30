# Permit decisions · 2026-12-30

Permit is the companion to AWS access for people and coding agents. It helps
them plan changes, checks those plans against rules and keeps evidence of
what happened.

**The product in one line.** Agents investigate freely, propose changes as
OpenTofu, and every AWS change can be traced to a reason and an approver, or
shows up as unplanned.

This document describes where Permit is going. The [README](README.md) covers
what works today, the [roadmap](ROADMAP.md) the order of work and
[ARCHITECTURE.md](ARCHITECTURE.md) the code.

## Why AWS only

Earlier versions brokered Kubernetes, two databases and Git as well. Each was
shallow. AWS had 72 hand-written reads and one kind of write. Depth in one
place is worth more than a thin layer over five, because a team can only rely
on a record that covers all of its AWS changes.

The sandbox stays because it makes the broker hard to bypass. It is not what
sets Permit apart. Planning, compliance and audit are.

The long-term picture is "terraform for agentic development". Iteration should
be fast, and changes documented, deterministic and repeatable.

## Decisions

| Question | Decision |
| --- | --- |
| Lasting changes | Go through **OpenTofu** |
| Restart, scale, failover and similar | Run as single approved `aws` commands |
| Who may change AWS | Agents plan and people confirm. Your own changes show their impact and ask |
| Reads | Run straight away and are recorded |
| Read output for agents | Complete, with secrets masked |
| Compliance | Rules on planned changes, plus evidence for auditors |
| Whatever bypasses Permit | CloudTrail accounts for it |

OpenTofu already provides change files, diffs, dependencies, references,
repeat runs and waiting for resources. Permit does not rebuild any of that.

## Understanding a command

Permit should understand every `aws` command, not a fixed list. It embeds one
catalog of all commands and options, generated from a released AWS CLI. The
installed models would match the CLI exactly, but they lack its renamed and
custom commands, and a decision could then differ between two computers. With
one catalog in Git, each new read shows up in review.

AWS publishes an access level for each operation, but marks `ssm GetParameter`,
`sts GetSessionToken` and `ec2 GetPasswordData` as plain reads, and some
changes too. A command is a read only if that level and its name agree. A
reviewed table holds the exceptions. **Unknown operations count as changes.**

| Class | Example | Agent | Person |
| --- | --- | --- | --- |
| Read | `ecs describe-services` | Runs, masked | Runs |
| Data | `s3api get-object` | Needs approval | Runs |
| Credential | `sts get-session-token` | Refused | Runs, recorded |
| Operation | Restart, run task, reboot | Proposes | Impact and confirmation |
| Configuration | `rds modify-db-instance` | Uses OpenTofu | Impact, confirmation and a drift warning |
| Access or delete | `iam attach-role-policy` | Uses OpenTofu | Impact and typed confirmation |

Masking combines AWS's own `sensitive` flags with Permit's paths and patterns.
The flags miss CloudFormation parameters, CodeBuild variables and EC2 user
data. Masking is best effort and the documentation must say so.

## Approving a change

**An approval covers one exact plan.** Its digest binds the operations, the
target identity and the rule revisions. For OpenTofu it also binds the saved
plan, Git commit, lock file, tool version and role. Permit checks again just
before applying and stops if the result would differ from what was approved.

- Proposing, approving and verified execution are separate and stay
  distinguishable in every view.
- An agent can never approve. Its session has no path to the approval files.
- Stopping a service needs its own confirmation per target.
- A write is attempted once. An unclear reply stops the plan and is reported
  as unconfirmed, never as success or failure.
- ECS operations keep today's readiness checks and conditional rollback. A
  failed OpenTofu apply is reported as partial, with no automatic rollback.

**OpenTofu configuration written by an agent is untrusted input** to a program
that holds credentials. It must run confined, without access to `~/.aws` or
Permit's files, and may execute only itself and providers whose checksums were
approved. Saved plans can hold secrets in cleartext, so they stay private and
are deleted after use.

## Rules

Rules are versioned Go code, tested with examples on both sides of each
boundary. The first set checks planned values for public ingress, public data,
encryption, deletion protection, wildcard IAM, required tags and regions.

- A value that is unknown until apply is reported as unknown, never as a pass.
- Violations block. Only a person can grant an exception, with a reason, for
  one plan.
- Checks are deterministic. AI may explain and draft, and never decides.
- `.permit.json` may tighten rules freely. Loosening them needs approval on
  the host. [The current file](README.md#share-an-aws-setup-draft) already
  works that way for reads.
- An updated rule shows its difference and asks before it takes effect.

Both a person and an agent should be able to predict a decision. `permit
explain` and the live path share one compiler. Each answer names the rule, its
revision, the reason and the next step.

## Evidence

Permit writes its decision to disk before a call and the outcome before the
result is released. If recording fails, protected work stops.

Its own record is not enough, because people and tools also use AWS directly.
`permit reconcile` compares CloudTrail with Permit's history and sorts changes
into *planned*, *unplanned* and *missing*. A gap in either record is reported
as *not checked*. An evidence export then lists the
reason, approver, rule results, exceptions, outcome and gaps for a period. It
supports change-management and logging controls and certifies nothing.

- Requested targets and names returned in data are recorded separately.
- Raw arguments, credentials, log lines and result bodies stay out of history.
- Local files have no independent integrity guarantee. The same user can alter
  them, and Permit must never claim otherwise.
- No telemetry and no automatic uploads.

## Two ways to run

| | Direct | Sandboxed |
| --- | --- | --- |
| How | `aws` and `tofu` wrappers in any shell | `permit codex`, `claude` or `sh` |
| Status | `aws`, `permit plan` and `permit apply` work today. A `tofu` wrapper is planned | Works today for `aws` |
| Protection | **A guardrail, not a lock** | The agent cannot read the AWS login or Permit's files |

In direct mode an agent with your credentials could call the real programs.
CloudTrail reveals that afterwards. The sandbox or a separate IAM role
prevents it.

The sandbox protects AWS credentials, Permit's files and code that the host
runs later. It leaves SSH, `gh`, kubeconfig and database credentials alone,
because Permit no longer offers a replacement and blocking them only broke
ordinary work.

Trust the developer, the operating system and the installed AWS CLI. Protect
against mistakes, misunderstood intent, prompt injection and disclosure. A
developer who deliberately disables Permit is outside the scope.

## Out of scope

- Other clouds, Kubernetes, databases and Git hosting
- A second configuration language next to OpenTofu
- Cost estimates, until plans exist to attach them to
- A hosted service. The client stays open source and works without one.
  Shared policy, team approvals and independent retention could be paid later

## Before a release

- Reproducible, signed binaries with minimal dependencies
- A regression suite for each advertised guarantee
- Test hosted agent sessions with existing logins, hooks and startup time
- Exercise live writes on disposable infrastructure with explicit consent
