# Permit architecture

Permit builds one Go executable. [DESIGN.md](DESIGN.md) describes the product
and trust assumptions. The [operator guide](README.md#review-permissions)
shows how to inspect a grant, preview a request and find the outcome.

## Follow one request

Start with [TestMixedChangeTrace](internal/broker/trace_test.go). It exercises
a mixed Kubernetes and ECS proposal using synthetic hosts. For a read, start
with [TestServiceBatches](internal/broker/service_status_test.go). It shows
how one summary becomes eight calls and one partial result.

1. **Select authority on the host.** [Settings](internal/settings/approval.go)
   loads the saved scope or named grant. [LoadAccess](internal/settings/access.go)
   resolves the operator's switches to grants for every request, so a running
   session follows them. A stale grant disables only its provider. A one-off AWS scope comes from explicit operator flags.
   A [project binding](internal/settings/project.go) lets the working tree
   narrow a private AWS approval. [Within](internal/aws/permissions.go)
   checks identity, preset, cluster, exclusions and enabled operations.
   Neither the working tree nor the client environment can grant authority.
2. **List and explain.** [Grants](internal/access/access.go) composes the
   effective rules of every provider that is on. The first word of a request
   selects the provider. `rules` shows this snapshot. `explain`
   runs the request compiler with no provider calls, journal entries or
   pending review. Git destination preview checks the branch rule without
   opening the checkout. The live path also validates the Git wire request.
3. **Compile again at the boundary.** [Dispatch](internal/broker/dispatch.go)
   compiles against the grants just loaded and receives a typed request.
   [Clients](internal/broker/clients.go) open on first use and never authorize. A decision contains the rule revision, public
   scope, condition, reason, next step and policy digest. Only the ephemeral
   request contains execution data such as SQL or a repository path.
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
| Effective authority and previews | [access](internal/access) | Compose grants and select one compiler |
| AWS operations | [aws](internal/aws) | Grouped `rules_*.go` definitions, arguments, presets, projections and IAM template |
| Kubernetes reads and logs | [kube](internal/kube) | Grant, namespace, resource grammar and filtered shapes |
| MySQL and Redshift | [database](internal/database) | Grant limits and reconstruction of one SELECT |
| Git | [git](internal/git) | Remote and branch scope, wire values and validation |
| Proposal and recovery decisions | [changes](internal/changes) | Strategy definitions, proposal grammar, approval, transition checks and receipts |
| Provider-specific changes | [aws/ecs](internal/aws/ecs), [kube/deployment](internal/kube/deployment) | Inspect state, prepare exact writes, check readiness and restoration |
| Protected execution | [broker](internal/broker) | Bind authority, journal requests, run the review worker and private Git mirror |
| Host clients | [broker/internal](internal/broker/internal) | Trusted process environment, AWS CLI, kubectl and database drivers including the RDS trust bundle |
| Local files | [settings](internal/settings), [audit](internal/audit) | Private approvals, review records, typed history, reports and retention |
| Operator switches | [settings/access.go](internal/settings/access.go), [cli](internal/cli/access.go), [console](internal/console/access.go) | Capabilities, rule exclusions, pinned grants and the Permissions page |
| Native sandbox and exchange | [session](internal/session), [ipc](internal/ipc) | Launch profiles, workspace checks and one-shot file transport |
| User interfaces | [cli](internal/cli), [cli/proxy](internal/cli/proxy), [console](internal/console), [display](internal/display) | Command routing, local formatting, terminal interaction and shared rule views |
| Separate experiment | [observe](internal/observe) | Offline transcript import |

[main.go](main.go) handles aliases and exit codes. The dependency direction
is from the user interfaces through the broker to policy and providers.
Go restricts imports of `broker/internal` to the broker tree. Provider
strategies receive narrow functions from [strategies.go](internal/broker/strategies.go).
The broker owns the credentials, clients and timers. Keep `policy`, `access`
and `changes` independent of files, subprocesses, networks and the UI.
[The dependency test](architecture_test.go) checks the production imports
of these packages and their provider dependencies. Update the shared
[agent instructions](internal/session/guidance.go) when changing commands.

## Review a permission change

Start with the provider's definition. An AWS operation declares its ID
through its service and operation key, a revision, IAM action, accepted
options, projected paths and the subset of identifier paths that can
enter history. [permissions.go](internal/aws/permissions.go) applies the
preset, exclusions and cluster restrictions. [request.go](internal/aws/request.go)
normalizes allowed forms into canonical arguments. [projection.go](internal/aws/projection.go)
filters the response before the client can query it.

Keep IDs stable and increment the affected rule or strategy revision when
semantics change, including code-only changes. Test an allowed example,
a blocked example, the projected output and evidence. Snapshot diffs also
catch a changed definition whose revision was accidentally left unchanged.
The policy digest covers effective definitions, public scope limits and
exclusions. It omits presentation source, account suffix and role hint so
host and client can compare the same digest. The saved approval separately
binds the private configuration. Neither digest authenticates a file.

A new operation needs an explicit preset or grant. Every enabled dependency
of a compound read must pass the same limits. A new provider or rule also
needs a capability in `settings/access.go`. Proposals are limited to the
platforms that are switched on and, for ECS, to one cluster.
A strategy cannot add a provider grant. A Git grant separately authorizes
fast-forward pushes within its branch patterns.

## Review a rollout or rollback

Start in [rules](internal/changes/rules.go) for the available actions,
[compile](internal/changes/compile.go) for proposal checks and
[strategy](internal/changes/strategy.go) for versioned rollout and recovery
requirements. [Outcome classification](internal/changes/outcome.go) decides
what can be inferred from a recheck, refusal or lost provider reply.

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

The development format starts in `~/Library/Application Support/Permit/v1`.
The previous prototype is left alone. Checkouts use physical paths hashed
into filenames. Each saved grant or checkout contains its configuration and
accepted snapshot. For project-bound approvals, the approved snapshot is a ceiling.
The ordinary checkout lookup checks installed rule drift before applying
the file from the physical approval directory. `rules --project --diff`
compares a proposal to that ceiling. `rules`, `explain` and the broker use the
effective selection. The [launcher](internal/session/launch.go) reserves
project paths and the [Git mirror](internal/broker/git_push.go) checks the
trees independently before signing or publishing.

The [private plan and decision files](internal/settings/review.go)
serve the active review.
The broker executes its in-memory plan. [Recovery](internal/audit/proposal.go)
requires a currently valid plan, the matching submission and a successful
inspection for each step in order. See [the trace tests](internal/broker/trace_test.go)
for a manual recovery after shutdown and examples of incomplete records.

The [versioned event format](internal/audit/trace.go) retains approved
request names, batch targets and identifiers from declared projected fields.
Resource records are split into bounded chunks. SQL literals, log lines,
credential material, raw commands and result bodies stay out of the journal.
Names and change counts can still be sensitive. The separate private recovery
record needs the actual versions for an inverse operation. Closed records
are pruned by age and size. Local files provide no independent tamper evidence.

## Verify a change

Run `go test -race -count=1 ./...` and `go vet ./...`. For macOS sandbox
coverage, build the binary and run the [native fixtures](README.md#local-trust-boundary).
Use `go list -deps .` to check dependency changes.
