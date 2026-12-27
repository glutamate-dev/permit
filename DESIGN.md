# Permit decisions · 2026-12-27

Help developers understand, approve and audit what coding agents do.
Optimize the maintainer's own daily use of Claude Code and Codex CLI on
macOS first. Start with AWS. Look for recurring tasks where an agent needs
avoidable guidance or the developer has to reconstruct what happened.
A developer should get value from observation alone.

The long-term value of Permit lies in the **rules, deployment strategies
and rollback strategies** it ships and the evidence behind them. Make the
[permission model](#policy-and-approval-semantics) a priority from the
start. Both a person and an agent should be able to predict a decision,
explain it and check it against the policy in force at the time.

Keep the local client open source and independent of a hosted service.
Organization policy distribution, longer retention and independent
integrity evidence are potential paid features.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the current package boundaries,
request flow and change state machine.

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
   constraints and optional developer feedback. Limit infrastructure writes
   to proposals that the operator switched on and require separate host
   approval for every plan. A Git grant is the exception. It approves fast-forward pushes to
   named branches in advance, because a push is additive and reviewable.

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

Retain sanitized metadata, approved read resource names and changes.
Distinguish requested targets from identifiers returned in filtered data.
Names can reveal infrastructure and customer context. Keep raw arguments,
SQL, log lines, credentials and result bodies out of the activity record.
Defer conversation capture and replay. Proposed defaults are 30 days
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
The history counts broker requests. Each request ID links its decision,
operation records, approved identifiers and outcome to the session's effective
rule set. Change events continue under the proposal ID after submission.
Setup and login checks, client-side presentation and other programs are
outside this record. The local writer prunes closed sessions on startup
using the proposed age and size defaults. Same-user tamper resistance,
configurable retention and independent evidence remain open.

[Change proposals](README.md#approved-change-sets-on-macos) accept bounded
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

[Brokered Git](README.md#git-on-macos) publishes one repository through the
host. The idea follows [gitbroker](https://github.com/paullewis-borman/gitbroker),
which runs Git in the agent's working copy. Permit avoids that because hooks
and config there can name programs that would run outside the sandbox. Commits
cross the boundary as bundles and enter a private mirror with object checks.
The host recreates them from their tree, parents, author date and message,
so an agent cannot supply a signature, committer or unknown header. A push
is attempted once. The host reads the branch back after an unclear result.
Server-side effects such as CI remain outside Permit's control.

The offline observer reads selected JSONL files and keeps no audit history.
It does not provide native enforcement.

A disposable macOS arm64 probe bundled @anthropic-ai/sandbox-runtime 0.0.84
using Bun. With a clean environment and only /usr/bin and /bin on PATH,
a non-root child could write a test workspace, could not read a synthetic
secret and could not append to a protected file. This exercised one shell
command, not a complete Claude or Codex session.

The native launcher now supports opt-in Bash and Zsh functions, developer
workflow arguments and a session summary. ECS cluster pinning is optional
within the configured account and region. The v1 settings directory starts
fresh and ignores prototype state. Next, test hosted sessions with existing
logins, agent hooks, startup cost and privileged local integrations. Verify
protection of audit files and IPC across subprocesses, audit failures and
interrupted sessions.
Check which AWS operations can actually be mediated before advertising coverage.

Release gates include fully open source client code, reproducible builds,
signed binaries, no mandatory cloud or root dependency, minimal dependencies,
no default telemetry and a security regression suite for each advertised
guarantee. The local development build has not met those release gates.

## Developer experience and product direction

The first audience beyond the maintainer is a small engineering team using
stock Claude Code or Codex and the AWS CLI, often with broader developer
access than they would delegate. The recurring value is fewer interruptions
and clear consequences for the actions that matter. Developers should be
able to leave agents working and understand their work when they return.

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

A **rule** says who may request which operation, on what resources, under
what conditions and with what limits on effects and returned data. A
**strategy** describes how to accomplish a task within those permissions.
Selecting a strategy cannot grant access.

Keep rules small enough to read and compare individually. Make the same
definitions available as a human-readable list and structured data, with
examples on both sides of each boundary. A reviewer should be able to
spot a broader grant in a diff without running an agent or reading the
provider integration.

### Explaining a decision

Design for three questions. What can I do in this session? Why would
Permit allow, block or require review for this request? What actually
happened?

[Effective rules](README.md#review-permissions) and the [preview](README.md#preview-other-providers)
use the same [provider compilers](internal/access/access.go) as live requests.
Both text and JSON identify the rule, revision, source, condition, scope and
next step. A permitted request can still fail a live identity, access or
state check. The preview creates no activity record.

For example, consider a session with ECS proposals pinned to `staging`. An agent
proposes `ecs worker desired=3`. Offline, `changes.propose` returns `review`,
the rollout and recovery revisions, `host_approval` and
`check_recovery_to_zero`. Only a live inspection can reveal that the service
currently has zero desired tasks. The [host review](README.md#review-in-a-separate-host-terminal)
then shows the increase and requires separate confirmation of a possible
return to zero. The plan binds that confirmation to `ecs worker` and the
rollback direction. A submitted proposal alone cannot authorize a write.

Use `permit status --events` and `permit status --request ID` on the host
to follow the recorded decision, plan, acceptance, readiness and any
recovery. Retain the original references and reason even if a future
built-in catalog changes. Keep rejected arguments and raw results private.

With proposals switched off the agent can inspect the service and cannot
propose this change. Direct `aws ecs update-service` calls are always blocked. Permission to propose, operator approval and
verified execution must remain distinguishable in every view.

### One session with live switches

A session is not tied to one provider. The operator keeps
[switches per checkout](README.md#choose-what-agents-may-do) for capabilities
and single rules, and the broker resolves them for every request.

- Fewer choices at launch must not mean fewer decisions about access. Switches
  name what they expose, and sensitive ones need a confirmation. Approval of
  each change plan stays separate.
- Switches live outside the tree and only the host can write them. They pin the
  accepted grant and can only narrow a project's approved maximum.
- The sandbox is fixed at launch, so it always protects what any provider could
  need. The cost is that direct `gh`, SSH and hook installation stop working.
- History records each change of access before the first decision under it.
- Combining sensitive reads with a way out is the main new risk. Permit warns
  and leaves the choice to the operator.

### Composing permissions

- Use named presets for daily operation with capability overrides and
  eventually constraints on costs, availability, recovery and security.
  Treat infrastructure metadata, logs, customer records, object contents,
  state files and secret values as distinct capabilities. Read access can
  disclose data or incur charges.
- Infer environments from account metadata, tags, names and infrastructure
  code. An onboarding skill could suggest classifications and policies
  using local observations. Allow explicit correction and treat unresolved
  environments as production. Frequency alone never grants access.
- For future layered policies, start with an explicit grant. Intersect it
  with applicable machine, organization, checkout, account, environment
  and session limits. A matching denial wins. Deny unknown capabilities
  and requests missing required scope. Show which constraint decided the
  result. Native AWS scopes currently select one built-in preset and can
  exclude individual rule IDs. Keep the team's identity provider and IAM.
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

### Building trust in the included strategies

For each strategy, publish the supported environments, permissions needed
for each step, preconditions, ordered effects, readiness checks, recovery
triggers and irreversible effects. Separate provider differences from
operator choices. For example, the same goal of a verified rollout needs
different [evidence on Kubernetes and ECS](README.md#what-permit-verifies).
If a required check or recovery action is unavailable, explain the gap
before review. Offer a permitted alternative such as inspection only.
Never silently drop a check or expand the grant.

Version rules and strategies alongside examples and regression tests.
Show what an update would newly allow, block or send for review, including
changes to rollback behavior. Require deliberate acceptance of broader
access. Document which cases have been exercised with fixtures and which
have been observed on real infrastructure.

## Project configuration and delegated credentials

A team should be able to share the answer to “what does diagnosing this
service take?” Each developer chooses which identity to use and reviews
what the agent will get. A project can ask for staging diagnostics even
when the developer routinely works in production. Switching branches must
never raise access above the approved maximum.

### A shared draft and a private approval

[ai-jail's configuration](https://github.com/akitaonrails/ai-jail#configuration)
separates global preferences from private policy for a physical project.
Its older in-tree files are migration inputs. Keep Permit's existing
private checkout store as the source of authority. Add a portable,
deliberately untrusted proposal for teams.

- Start with one task in [`.permit.json`](README.md#share-an-aws-setup-draft).
  Use the existing AWS preset, explicit cluster scope and optional rule
  exclusions. No identity, executable, interpolation, includes or hooks.
  Keep provider semantics in the Go catalog. Avoid a second rule language.
- Preview without looking up credentials. First setup can discover the file.
  Explicit project setup shows a diff from any previous approval. The
  operator supplies identity and confirms after verification. Recheck the file before saving the reviewed
  maximum outside the tree. Never execute repository configuration.
- On launch, find the private approval first. Only a project binding reads
  the file at that approval's root. Allow any subset of the approved scope
  that preserves explicit exclusions. This includes returning to the
  approved maximum after temporary restrictions. A broader request needs
  review. Missing or invalid files stop launch. A changed installed rule
  still goes through the existing revision check.
- Reserve the file path in native profiles. Check incoming commits separately
  in the Git mirror because the index can differ from the working tree.
  Teams should protect policy changes in their normal code review process.
  Trusting everyone with repository write access would also trust unreviewed
  branches, downloaded patches and local edits.
- Later, let a project request named tasks across providers. Resolve each
  against host-selected grants. Show missing capabilities and conflicting
  pins before launch. Intersect applicable limits and carry denials across
  every dependency. Never pick a profile, switch on proposals or approve
  a plan by matching a name in a checkout.

### Using a credential without disclosing it

[Bromure Agentic Coding](https://github.com/rderaison/bromure) swaps
stand-ins at a host proxy outside a VM. [nono's credential modes](https://nono.sh/docs/cli/features/credential-injection)
distinguish proxy injection from exposing a value in the process environment.
Permit already has a good path for AWS. The broker reconstructs an approved
operation and runs the host CLI. Keep signing and identity checks there.

For a client that requires a bearer token, first try one read-only service
with a configurable endpoint and a synthetic upstream. The following is a
design for an experiment, outside current enforcement.

1. The host chooses the secret source, HTTPS origin, fixed route, method,
   accepted inputs and projected response. The agent sees a short-lived
   opaque stand-in. Keep plaintext out of inherited environment, arguments,
   files and IPC. Check alternate sources such as login caches separately.
2. Bind use to the session, service and operation. Any process able to copy
   the stand-in may try to spend that authority. Claim per-tool isolation
   only with an independently enforced caller boundary. Expire on session
   end and revoke on host cancellation.
3. Validate before resolving the secret. Sync the decision first. Construct
   a fresh request and set one authorization header on the host. Reject
   unexpected destinations, duplicate credentials, redirects and unsupported
   methods. No arbitrary forwarding, TLS interception or text substitution
   across commands, bodies or logs.
4. Validate and bound replies, including errors. Withhold reflected tokens
   and unexpected fields. Record rule, decision and outcome without either
   token, URLs containing input, headers or bodies. Stop on recording failure.
   A timeout leaves the outcome uncertain. Never fall back to plaintext.

### What else to borrow from nono

| Reference | Permit decision and proof to seek |
| --- | --- |
| [Profiles](https://github.com/nolabs-ai/nono#readme) | Extend the preflight view to show workspace writes, readable credential sources, inherited variable **names**, network reach and broker grants separately. Mark unknown coverage. Compare the preview against native child probes. |
| [Tool isolation](https://nono.sh/docs/cli/features/tool-sandbox) | Give each trusted helper a minimal environment, filesystem and network scope. Exercise subprocesses and helper chains such as Git invoking SSH. A PATH alias alone cannot establish caller identity. |
| [Network policy](https://nono.sh/docs/cli/features/networking) | Separate ordinary research traffic from credentialed routes. Prove what happens to direct SDK calls, raw connections and loopback when a broker exits. Report gaps alongside allowed routes. |
| [Audit](https://nono.sh/docs/cli/features/audit) | Distinguish event capture, verification of recorded events and independent retention. Test truncation and whole-session deletion against a separately protected checkpoint before claiming tamper evidence. |
| [File recovery](https://nono.sh/docs/cli/features/atomic-rollbacks) | Prototype opt-in review of a bounded workspace against a pre-run baseline including dirty files. Preserve concurrent edits, require confirmation and keep private file contents out of history. Infrastructure recovery still needs provider checks. |
| [Instruction trust](https://nono.sh/docs/cli/features/trust) | Later, show provenance and changes for shared instructions and skills. Verified origin cannot authorize a provider action. |

Evaluate nono as an optional isolation backend against the same native
fixtures before building another supervisor. Check startup time, existing
logins, denial behavior, helper isolation and offline operation. Keep
Permit's deterministic provider checks, plan review and recovery independent
of the backend. None of these references is a runtime dependency.

## Where a request runs

The native proxies already exchange requests and replies through
[per-session files](internal/ipc). The [launcher](internal/broker/launch.go) selects the
trusted handler. This works with networking disabled in the sandbox.
Only operations submitted to the broker are mediated.

Model each supported process invocation as a typed remote procedure call
(RPC) so a trusted broker could route it to a separate machine for
isolation. Keep local execution as the default. gRPC is one possible
transport for a future remote executor. Preserve the CLI and the same
permission decisions on either route. A trusted configuration selects
the executor. The agent cannot choose a more privileged destination.

For a remote experiment, authenticate both ends and bind each call to the
session, request ID, operation, scope and policy revision. The executor
must validate the request, use its own scoped credentials, record the
decision and return a bounded result. After a lost write response, check
the recorded outcome by ID. Never retry the write or fall back to another
machine automatically.

Routing general workspace processes would also require an isolated
workspace with explicit rules for files, environment, streams, cancellation
and network access. Keep arbitrary code away from credentialed handlers.
Moving a handler alone leaves other subprocesses and direct SDK calls
outside its control.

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
