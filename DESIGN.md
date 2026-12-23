# Permit decisions · 2026-12-23

Help developers understand, approve and audit what coding agents do.
Start with Claude Code and Codex CLI on macOS and AWS. A developer should
get value from observation alone. Keep the local client open source and
independent of a hosted service. Organization policy distribution, longer
retention and independent integrity evidence are potential paid features.

## First release targets

1. Show a chronological command stream with an infrastructure summary.
   Distinguish tool requests, authorized API calls and confirmed outcomes.
   Record observed AWS operations, affected resources, verified changes and
   local commands. Mark missing evidence explicitly. A transcript alone cannot
   prove that a command ran, inspected data or caused a change.
2. Keep normal native launches, existing agent logins and cross-repository
   work. Preserve uncommitted changes. Support Homebrew, local databases,
   configurable Git signing, SSH and approved Kubernetes access. Test Docker
   and Colima separately before claiming isolation when enabled.
3. Start with named AWS diagnostics presets, capability overrides and a
   conservative fallback for unknown environments. Account, organization,
   repository, machine and session settings can refine scope. Repository
   content must never grant privileges on its own. AI may suggest policy
   changes and explain plans. Require explicit human acceptance.
4. For enforcement, deny by default outside supported scope. Review concrete
   groups of changes as plans. Bind approvals to the session, exact operations
   and relevant state. Return pending decisions without blocking unrelated
   work. Distinguish final refusals from retryable decisions. Provide reasons,
   constraints and optional developer feedback. Limit writes to explicit
   change sessions and require separate host approval for every plan.

Later goals include estimating provisioning, recurring and usage costs,
checking recovery and security constraints and adding other service providers.

## Trust and data

Trust the developer and OS. Protect against mistakes, misunderstood intent,
prompt injection, disclosure and unplanned spend. A developer deliberately
disabling Permit and a compromised agent distribution are outside initial scope.

A trusted writer outside the agent boundary must record a decision durably
before a protected action proceeds and record its outcome separately.
Stop protected execution if recording fails. Show incomplete outcomes after a
crash. Enforce append-only access against the sandboxed agent, including
attempts to alter the writer, configuration or earlier records. A shared
user account and file permissions alone do not establish this property.
Never claim that imported records or unmediated actions have this guarantee.

Retain sanitized metadata, parameters and changes. Exclude raw output by
default. Defer conversation capture and replay. Proposed defaults are 30 days
and 1 GiB, whichever limit is reached first, configurable by the developer.
Only the trusted writer may rotate old records. Distinguish deliberate
retention from loss of audit capacity.

No telemetry by default. Keep operational diagnostics and aggregated community
statistics separately opt-in. Offer recurring opportunities to preview and
submit feedback. No automatic uploads of transcripts.

## Evidence and remaining work

The native macOS experiment in [README.md](README.md#local-aws-reads-on-macos)
puts an `aws` program proxy on PATH inside each agent sandbox. Keep
the interface familiar when agents already know the command. Validate
operations, arguments, account, optional role ID and response fields in
a separate broker. Query expressions run in the client on projected JSON.
Only commands submitted to the broker receive these checks.
The host still trusts the installed CLI and named profile. Local session files
and terminal messages provide no independent audit or same-user isolation.

The native host now writes one private activity file per session, syncs a
broker decision before executing a request, and records the outcome before
releasing results. A session can contain several AWS calls for one request.
The history counts broker requests and retains selected metadata only.
Setup and login checks, client-side presentation and other programs are
outside this record. The local writer prunes closed sessions on startup
using the proposed age and size defaults. Same-user tamper resistance,
configurable retention and independent evidence remain open.

[Change sessions](README.md#approved-change-sets-on-macos) accept bounded
scale, restart and version proposals for Kubernetes Deployments and ECS
services. One operator decision covers the ordered set across providers.
The host holds an immutable plan in memory and publishes a private preview.
It accepts a matching decision only while that session is alive. Scaling
to zero requires a separate typed confirmation per target, including any
return to zero in the recovery plan. The broker verifies identity, version
and scale across the set and again before each dispatch. This allows repairs
to degraded workloads. Kubernetes tests identity and resource version in
the patch. ECS can race between inspection and update.

The broker records acceptance, then reads back the exact change and waits
for provider readiness after each forward or recovery write. A rejection
or stale target triggers conditional restoration in reverse order. A
confirmed rollout failure can also restore the failed target itself.
Uncertain replies, conflicting observations and verification timeouts stop
the set. Manual recovery requires a fresh host review of live targets and
the original plan retained alongside the session history.

The current Docker experiment still uses projected data. It cannot establish
which records the agent consumed. The offline observer reads selected JSONL
files and keeps no audit history. Neither provides native enforcement.

A disposable macOS arm64 probe bundled @anthropic-ai/sandbox-runtime 0.0.84
using Bun. With a clean environment and only /usr/bin and /bin on PATH,
a non-root child could write a test workspace, could not read a synthetic
secret and could not append to a protected file. This exercised one shell
command, not a complete Claude or Codex session.

The native launcher now supports opt-in Bash and Zsh functions, developer
workflow arguments and a session summary. ECS cluster pinning is optional
within the configured account and region. Legacy listing-only settings keep
their meaning. Next, test hosted sessions with existing logins, agent hooks,
startup cost and privileged local integrations. Verify protection of audit
files and IPC across subprocesses, audit failures and interrupted sessions.
Check which AWS operations can actually be mediated before advertising coverage.

Release gates include fully open source client code, reproducible builds,
signed binaries, no mandatory cloud or root dependency, minimal dependencies,
no default telemetry and a security regression suite for each advertised
guarantee. The local development build has not met those release gates.

## Developer experience and product direction

The initial audience is a small engineering team using stock Claude Code or
Codex and the AWS CLI, often with broader developer access than they would
delegate. The recurring value is fewer interruptions and clear consequences
for the actions that matter. Developers should be able to leave agents
working and understand their work when they return.

Observation is useful by itself. Keep it independent of sandbox installation
and credential setup. For protected sessions, aim for a single install,
ordinary agent commands, existing authentication and automatic protection
that requires a conscious decision to disable. Avoid seconds of startup
overhead. Measure startup and per-request cost on real workflows. Native
execution takes priority over maintaining a separate container environment.

Start with inline feedback and a dedicated terminal activity view. Combine a
chronological record across sessions with a summary of resources inspected,
confirmed changes and blocked actions. Goal-based summaries, a local web
interface, remote notifications and mobile approvals can follow demand.
Wireframes, command names and milestones are proposals until tested.

A hosted offering could distribute organization defaults, coordinate team
approvals and provide independent retention and tamper evidence. Keep core
logic, local policies, approvals, history and review open source. Conversation
capture and replay would require separate privacy and consent decisions.
No pricing, telemetry service or hosted architecture has been chosen.

## Policy and approval semantics

- Use named presets for daily operation with capability overrides and
  eventually constraints on costs, availability, recovery and security.
  Treat infrastructure metadata, logs, customer records, object contents,
  state files and secret values as distinct capabilities. Read access can
  disclose data or incur charges.
- Infer environments from account metadata, tags, names and infrastructure
  code. An onboarding skill could suggest classifications and policies
  using local observations. Allow explicit correction and treat unresolved
  environments as production. Frequency alone never grants access.
- Consider machine, organization, repository, account, environment and task
  scope. Precedence and conflict resolution remain open. No untrusted input
  may broaden authority. Keep the team's existing identity provider and IAM.
- Distinguish allow, notify, review and deny. Observation reports what it
  saw. Enforcement requires a trusted boundary. Unknown operations should
  not become permitted merely because the operator has broad credentials.
- Favor an OpenTofu-style review of a bounded plan. Show expected effects,
  resource scope, cost, recovery options and uncertainties. Recheck relevant
  state before execution. New effects or changed assumptions require review.
  A pending request should have an identifier and a way to learn the result.
  A retry must not duplicate a completed change. A refusal should communicate
  policy, human feedback and constraints for a revised proposal when appropriate.
- Use deterministic checks for enforcement. AI can help explain, classify and
  draft changes for deliberate review. Prioritize direct provisioning costs,
  recurring changes and usage costs such as log scans and data transfer.
  Token and third-party charges are possible extensions. A cumulative session
  budget is outside the current focus.

## Native integration questions

Keep the trusted policy engine, approval channel, AWS credential material and
audit writer outside the agent. Evaluate [Claude Code hooks](https://code.claude.com/docs/en/hooks)
and [Codex hooks](https://developers.openai.com/codex/hooks/) for observation,
feedback and retry signaling. A hook alone cannot account for every action
of an arbitrary subprocess. A shell function only covers launches using it.

Investigate [Anthropic Sandbox Runtime](https://github.com/anthropics/sandbox-runtime)
for filesystem and network isolation and its
[proxy decision protocol](https://github.com/anthropics/sandbox-runtime/blob/main/docs/srt-proxy.md).
Verify how native isolation, request inspection and AWS signing compose.
Compare [iron-proxy](https://github.com/paradigmxyz/iron-proxy) before building
credential mediation. Keep a separate AWS-enforced permission ceiling where
possible. Check what happens when the agent, broker or hooks fail independently.

Preserve Git history and approved cross-repository access. Explicitly test
signing, SSH, kubectl, Docker sockets, Colima, local databases, Homebrew
tools and research traffic. These can confer independent authority. Test
whether a protected session can reach the developer's credentials through
another tool before claiming isolation. Developer convenience alone is
insufficient evidence for a security guarantee.

Forward necessary non-sensitive environment values. Prefer letting a tool use
a secret through a trusted operation while exposing only its existence to the
agent. Arbitrary code receiving plaintext can read it. Explore bounded JSON
and Base64 inspection and input/output redaction before supported results
reach a model. Redaction remains best effort. Explain interventions without
putting sensitive content in logs.

Other projects considered during discovery include
[gVisor](https://github.com/gvisor/gvisor),
[bVisor](https://github.com/butter-dot-dev/bvisor),
[MaibornWolff Sandbox](https://github.com/MaibornWolff/sandbox),
[Leash](https://github.com/strongdm/leash),
[Gryph](https://github.com/safedep/gryph),
[Destructive Command Guard](https://github.com/Dicklesworthstone/destructive_command_guard)
and [OneCLI](https://github.com/onecli/onecli). These are research references,
not dependencies.
