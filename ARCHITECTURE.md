# Permit architecture

Permit builds one Go executable. [DESIGN.md](DESIGN.md) describes the product
and trust assumptions. The [operator guide](README.md#review-permissions)
shows how to inspect rules, preview a request and find the outcome.
Everything here covers AWS. The [roadmap](ROADMAP.md) lists what is planned.

## Follow one request

Start with [TestMixedChangeTrace](internal/broker/trace_test.go). It exercises
one ECS proposal with a scale-up, a restart and a scale to zero using a
synthetic host. For a read, start
with [TestServiceBatches](internal/broker/service_status_test.go). It shows
how one summary becomes eight calls and one partial result.

1. **Select authority on the host.** [Settings](internal/settings/approval.go)
   loads the saved scope. [LoadAccess](internal/settings/access.go) resolves
   the operator's switches for every request, so a running session follows
   them. A one-off AWS scope comes from explicit operator flags.
   A [project binding](internal/settings/project.go) lets the working tree
   narrow a private AWS approval. [Within](internal/aws/permissions.go)
   checks identity, cluster and exclusions.
   Neither the working tree nor the client environment can grant authority.
2. **List and explain.** [Grants](internal/access/access.go) composes the
   effective rules for reads and proposals. The first word of a request is
   `aws` or `changes`. `rules` shows this snapshot. `explain` runs the request
   compiler with no provider calls, journal entries or pending review.
3. **Compile again at the boundary.** [Dispatch](internal/broker/dispatch.go)
   compiles against the access just loaded and receives a typed request.
   [Clients](internal/broker/clients.go) open on first use and never authorize.
   A decision contains the rule revision, public scope, condition, reason,
   next step and policy digest.
4. **Record and execute.** [Journal.Begin](internal/audit/trace.go)
   checks that the snapshot in force covers every authorized reference and
   syncs the decision. After a switch, an `access` event with the new snapshot
   is synced first. A denial or usage error is terminal. Approved names
   and provider operations have separate records. The broker returns data
   only after recording the outcome. A failed append stops protected work.
5. **Follow the evidence.** [History](internal/audit/read.go) joins by
   host-generated request ID, including calls interleaved with asynchronous
   approval. For a repeated proposal or a session status query, follow
   `changeRequest` with `permit status --request ID` to see the original
   request, plan and any subsequent manual recovery.
   The reader uses recorded versions, events and references. It never
   reauthorizes old requests against today's catalog.

## Find the owner

All paths in this table are under [internal/](internal).

| Change | Start here | Responsibility |
| --- | --- | --- |
| Rule identity, decisions, scopes, snapshots and diffs | [policy](internal/policy) | Shared Go values and deterministic checks |
| Effective authority and previews | [access](internal/access) | Compose reads and proposals, and compile each request |
| What a session may read | [aws/permissions.go](internal/aws/permissions.go), [aws/request.go](internal/aws/request.go) | Rules, exclusions, the ECS cluster limit and the compiled request |
| Every `aws` command | [aws/commands](internal/aws/commands) | Generated catalog, reviewed exceptions and strict parser |
| Resource names in history | [aws/names.go](internal/aws/names.go), [aws/evidence.go](internal/aws/evidence.go) | Reviewed options and response fields for each read |
| `aws` outside a session | [cli/direct.go](internal/cli/direct.go), [broker/direct.go](internal/broker/direct.go), [session/caller.go](internal/session/caller.go) | Recognize the caller, confirm a change, run the real CLI and share one history file per folder and day |
| Secrets in responses | [aws/mask](internal/aws/mask) | AWS's sensitive fields plus names and formats |
| What an OpenTofu plan changes, and who sees which value | [tofu](internal/tofu) | Parse, mask, compare and shorten plans. No files or programs |
| Running OpenTofu | [broker/internal/tofucli](internal/broker/internal/tofucli), [broker/tofu.go](internal/broker/tofu.go) | Private copy, sandbox profile, AWS-only proxy, approval of a directory and one-time apply |
| Proposal and recovery decisions | [changes](internal/changes) | Strategy definitions, proposal grammar, approval, transition checks and receipts |
| ECS changes | [aws/ecs](internal/aws/ecs) | Inspect state, prepare exact writes, check readiness and restoration |
| Protected execution | [broker](internal/broker) | Bind authority, journal requests and run the review worker |
| Changes seen by CloudTrail | [trail](internal/trail), [broker/reconcile.go](internal/broker/reconcile.go) | Sort events by origin and match them to sent writes. The broker reads the pages |
| Host client | [broker/internal](internal/broker/internal) | Trusted process environment and the AWS CLI |
| Local files | [settings](internal/settings), [audit](internal/audit) | Private approvals, review records, typed history, reports and retention |
| Operator switches | [settings/access.go](internal/settings/access.go), [cli](internal/cli/access.go), [console](internal/console/access.go) | Capabilities, rule exclusions and the Permissions page |
| Native sandbox and exchange | [session](internal/session), [ipc](internal/ipc) | Launch profiles, workspace checks and one-shot file transport |
| User interfaces | [cli](internal/cli), [cli/proxy](internal/cli/proxy), [console](internal/console), [display](internal/display) | Command routing, local formatting, terminal interaction and shared rule views |

[main.go](main.go) handles the `aws` alias and exit codes. The dependency
direction is from the user interfaces through the broker to policy and `aws`.
Go restricts imports of `broker/internal` to the broker tree. The ECS strategy
receives narrow functions from [strategies.go](internal/broker/strategies.go).
The broker owns the credentials, client and timers. Keep `policy`, `access`,
`changes` and `trail` independent of files, subprocesses, networks and the UI.
[The dependency test](architecture_test.go) checks the production imports
of these packages. Update the shared
[agent instructions](internal/session/guidance.go) when changing commands.

## Review a permission change

One rule, `aws.reads`, allows every command that the catalog calls a read.
[request.go](internal/aws/request.go) checks the command, the operator's
limits, each option and the ECS cluster, in this order.
[response.go](internal/aws/response.go) masks the answer before the client can
query it. A new ECS read must be placed on one side of the cluster limit, and
a test fails until it is.

Only values listed in [names.go](internal/aws/names.go) enter history. Before
adding a read there, check that its options and fields hold plain names, never
free text, addresses, endpoints or tags.

Update the catalog for a new AWS CLI
with the [generator](internal/aws/commands/generate/main.go), which needs the
CLI's Python package directory and AWS's service reference as JSON files.
Review the diff of `commands.txt`, above all commands that became a `read`.
Put exceptions with a reason into `overrides.txt`. A test fails if a read
disagrees with AWS's access level or a changing verb without an entry there.
Extend the synthetic secrets in the [mask tests](internal/aws/mask/mask_test.go)
before changing a mask.

Keep IDs stable and increment the affected rule or strategy revision when
semantics change, including code-only changes. Test an allowed example,
a blocked example, the masked output and evidence. Snapshot diffs also
catch a changed definition whose revision was accidentally left unchanged.
The policy digest covers effective definitions, public scope limits and
exclusions. It omits presentation source, account suffix and role hint so
host and client can compare the same digest. The saved approval separately
binds the private configuration. Neither digest authenticates a file.

Every step of a compound read must pass the same limits. Proposals are limited to one ECS
cluster. A strategy cannot widen the scope.

## Review a rollout or rollback

Start in [rules](internal/changes/rules.go) for the available actions,
[compile](internal/changes/compile.go) for proposal checks and
[strategy](internal/changes/strategy.go) for versioned rollout and recovery
requirements. [Outcome classification](internal/changes/outcome.go) decides
what can be inferred from a recheck, refusal or lost reply.

The [queue](internal/broker/change_queue.go) turns a valid proposal into a
private, immutable [plan](internal/changes/plan.go) after live inspection.
Its digest covers the request ID, original session, exact scope, ordered
operations, state fingerprints, policy identity and strategy references.
The policy digest covers only what the plan depends on. A separate access
digest links it to all rules of the session at submission. Each queued plan
keeps the clients it was reviewed with. Switching proposals off cancels
pending plans and lets a started one finish.
The [host review](internal/broker/change_review.go) records one decision
for this digest and a separate confirmation for each target whose forward
or inverse count becomes zero. Feedback is available in the active session.

[Progress.Advance](internal/changes/progress.go) validates the same events
for the live worker, history and recovery. The worker validates each next
transition before persisting it and publishes the new receipt after sync.
The submission outcome and the final state of the change set are distinct.

| Evidence | Decision |
| --- | --- |
| Approved plan | Recheck the whole set, retain the private recovery record, then recheck each step before writing |
| Provider accepted the exact update | Record the acceptance fingerprint and observe the expected workload until ready |
| Refusal or stale later target | Consider previously accepted changes in reverse order |
| Confirmed rollout failure | Recheck the failed target first and verify it still matches before restoring |
| Unclear dispatch, observation drift, timeout or lost restore reply | Stop automatic writes and surface uncertainty |
| Manual recovery | Lock the original record, replay the evidence, verify current authority and live state, then require a fresh host decision |

See [apply](internal/broker/change_apply.go), [verification](internal/broker/change_verify.go),
[automatic recovery](internal/broker/change_rollback.go) and [manual review](internal/broker/change_manual.go).
A restart itself is irreversible. A successful provider response alone cannot
establish readiness. ECS still has a race between inspection and update.

## Storage and privacy

Private state lives in `~/Library/Application Support/Permit/v2`. Files in
`v1`, from builds that covered other providers, are never read or changed.
Checkouts use physical paths hashed into filenames. Each saved checkout
contains its configuration and accepted snapshot. For project-bound approvals, the approved snapshot is a ceiling.
The ordinary checkout lookup checks installed rule drift before applying
the file from the physical approval directory. `rules --project --diff`
compares a proposal to that ceiling. `rules`, `explain` and the broker use the
effective selection. The [launcher](internal/session/launch.go) reserves
project paths against writes from the session.

The [private plan and decision files](internal/settings/review.go)
serve the active review.
The broker executes its in-memory plan. [Recovery](internal/audit/proposal.go)
requires a currently valid plan, the matching submission and a successful
inspection for each step in order. See [the trace tests](internal/broker/trace_test.go)
for a manual recovery after shutdown and examples of incomplete records.

The [versioned event format](internal/audit/trace.go) retains approved
request names, batch targets and identifiers from declared projected fields.
Resource records are split into bounded chunks. Credential material, raw commands and result bodies stay out of the journal.
Names and change counts can still be sensitive. The separate private recovery
record needs the actual versions for an inverse operation. Closed records
are pruned by age and size. Local files provide no independent tamper evidence.

`permit reconcile` holds complete CloudTrail records only while
[Parse](internal/trail/event.go) reduces them to names. It takes the target of
each sent write from the recovery record, because a session's scope can change
after a proposal. Any gap in the evidence, such as an unread page, makes a
write *not checked* and never *missing*. Every request from the broker carries
the app ID `permit` in its user agent.

## Verify a change

Run `go test -race -count=1 ./...` and `go vet ./...`. For macOS sandbox
coverage, build the binary and run the [native fixtures](README.md#local-trust-boundary).
Use `go list -deps .` to check dependency changes.
