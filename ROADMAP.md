# Permit roadmap and handoff

Updated 2026-12-27. The milestones below are a proposed sequence.
See [DESIGN.md](DESIGN.md) for product decisions and
release gates and [README.md](README.md) for what works now.

## Current priority · Daily use with Claude Code and Codex

Improve the maintainer's own workflow first. Start with one recurring
task such as diagnosing an ECS rollout. Can the agent discover the reads
it may use, correct a typo on its own and continue other work after a
refusal? Can the developer tell what was allowed and what actually ran
without reading the whole conversation?

1. Use [`permit rules`](README.md#review-permissions) and
   [`permit explain`](README.md#preview-other-providers) to check one task
   across grants. Use `permit status --events` and `--request ID` to compare
   the actual request, approved names, host operations and outcome. Check
   whether a developer can tell what was inspected without reading a transcript.
2. Turn confusing decisions into synthetic regression cases. Measure how
   often developers intervene after a refusal or a changed rule. The
   [architecture guide](ARCHITECTURE.md) links the end-to-end fixtures.
3. Exercise `rules --diff` during real upgrades. Test whether broader fields,
   removals and changed revisions are easy to spot. Evaluate a decision-level
   comparison of candidate presets and strategy changes across releases.
   Per-plan approval already binds rollout and recovery revisions.
4. Use one session with [live switches](README.md#choose-what-agents-may-do)
   for a week. Check which capabilities stay on, whether the uniform sandbox
   blocks useful work and whether agents recover after access changes.

## Project setup and credential isolation

Follow the [design and comparison](DESIGN.md#project-configuration-and-delegated-credentials).
Use one staging service for the first two milestones so the developer can
compare what the project requested with what actually ran.

1. **Share AWS rules.** [Project setup](README.md#share-an-aws-setup-draft)
   supports offline preview, diffs and an approved maximum. Check that a
   branch switch can narrow access without prompting and that teams
   understand when the full approved scope can return.
   Repeat setup with two different developer profiles and the same draft.
2. **Show the complete launch boundary.** Compare effective provider rules
   with filesystem, environment and network access on each native profile.
   Test a child process as well as the agent. Benchmark an optional nono
   backend against the same fixtures before choosing an integration.
3. **Replace one synthetic credential.** Try a fixed read endpoint with a
   host-held bearer token. Inspect child environment, IPC, output and history
   for both tokens. Check wrong route, expiry, replay after shutdown, reflected
   secrets, redirects, recording failure and ambiguous upstream outcomes.
   Require a separate review before using a real service.
4. **Expand only after those checks.** Try a second task using an existing
   named grant. Demonstrate that missing grants and conflicting limits fail
   closed. Evaluate independent audit verification and opt-in file recovery
   separately, including interrupted runs and edits by another process.

## AWS program proxy and sandbox

Use the ordinary `aws` command from Claude Code, Codex or a shell. Keep
the credentialed host CLI separate from sandboxed clients. The terminal
console, setup, role pinning and policy template are described in the
[local guide](README.md#local-aws-reads-on-macos). A production rollout
still needs review of actual IAM grants, alternate credential sources,
agent network access and real hosted sessions. Preserve offline denial
tests for each new action and output field.

The native path now supports ECS diagnostics and broader metadata presets,
explicit exclusions, optional ECS pins, scoped ARN inputs, distinct
usage and policy errors, opt-in Bash/Zsh functions and persistent local
session summaries. Use `permit status --events` to review broker activity.
This history is separate from transcript import. The next acceptance check
is a hosted conversation with each agent using synthetic ECS data, with
explicit operator consent for the model calls. Check fresh and resumed
sessions, automatic correction of malformed reads and continued independent
work after a policy refusal.

## Combined change review

[Change proposals](README.md#approved-change-sets-on-macos) support
asynchronous approval for Kubernetes Deployments and ECS services together.
Local tests use the AWS CLI and kubectl against loopback servers with
synthetic data, and the three native sandbox profiles. They cover direct write
denials, review isolation, scale-to-zero confirmation, drift, replay,
readiness checks, failed rollout recovery and manual rollback after a lost
response. Next, check operator comprehension and provider behavior on
disposable infrastructure with explicit authorization. Live writes and
production IAM remain unverified.

## Brokered Git

[Brokered Git](README.md#git-on-macos) pushes pre-approved branches with commits
created on the host. Tests use a local bare remote and a throwaway SSH signing
key, including pushes under the three native sandbox profiles. They cover
hostile bundles, planted hooks and config, divergence, rejected pushes and lost
replies. Next, check HTTPS and SSH remotes, GPG prompts and a hosted agent
conversation. Then consider linked worktrees and optional host review per push.

## Observer work

Start with the question "What did my agents do while I was away?"
A developer should get an answer from existing sessions before granting
AWS access, enabling hooks or changing how they launch agents.

1. Run the existing baseline from the repository root.

   ```sh
   go test -race ./...
   go vet ./...
   go build .
   ./permit observe testdata/example.jsonl
   ```

   Expect three shell requests, two direct AWS command prefixes, two linked
   results and no malformed records. The mixed sample is synthetic. Review observe.go and
   observe_test.go before changing the importer.
2. Local validation on 2026-12-21 matched independent counts of Claude
   Bash calls and Codex CommandExecution completions. The local Codex
   files used item_completed events. Direct exec_command request pairing
   still needs a real sample. Keep only minimal synthetic fixtures in Git.
3. Coverage now separates known background messages and other tool
   results from import warnings. Keep unknown records visible and test new
   formats for collisions with shell request IDs.
4. `permit observe --since 24h` now discovers local sessions and displays
   the scope and UTC window. Next explore live hooks and a terminal view
   for concurrent sessions. Keep explicitly
   selected files usable without installation. Decide how to deduplicate
   replayed and live events before combining them.

A useful checkpoint is a developer finding a meaningful AWS operation from a
previous session in under a minute, without uploading data. Learn whether
people return to the observer voluntarily. Avoid building a dashboard or
adding credential management to validate this.

## Later milestones

| Proposed milestone | Scope | Evidence to seek |
| --- | --- | --- |
| 0.2 Protect | Native sandbox, independent audit writer, secret filtering | Agent cannot alter prior records. Disk-full and crash tests fail safely. |
| 0.3 Authorize | AWS request mediation, presets and explicit scope | CLI and SDK tests demonstrate what is enforced, including denied operations. |
| 0.4 Review | Grouped plans, asynchronous decisions and recovery | Changes match the approved plan. Unrelated work can continue. |
| 0.5 Understand | Cost estimates, recovery checks, policy recommendations | Show assumptions and unknowns. Measure unnecessary prompts and overrides. |

The broader goal is safe delegation across cloud infrastructure, Kubernetes,
databases and external services. AWS comes first. Prioritize program proxies
and sandbox enforcement. SDK calls require separate coverage.

### A library of tested rules and strategies

The built-in library now includes versioned Go rules, provider rollout
checks and conditional recovery. Expand its examples with provider evidence
from authorized trials. For each supported environment and permission level,
show which steps are possible, what needs approval and when to stop.
Test a successful rollout, insufficient access, drift, confirmed failure
and a lost reply. Include expected decisions and recovery outcomes with
each version so a reviewer can see what changed.

### Optional remote execution

When a workflow needs a separate machine, try one read-only operation
through a [remote executor](DESIGN.md#where-a-request-runs). Compare
local and remote decisions, filtered output and audit records using the
same fixtures. Test a mismatched identity, replay and disconnect before
considering writes. Evaluate gRPC at that point. Keep the local path
usable without a network service.

## Prior evidence

The native `permit local` experiment works independently of the observer.
Offline checks on macOS covered Claude and Codex version launches,
an ECS discovery and diagnosis using returned ARNs under all three sandbox
policies, synthetic service counts, command denials and a fake host CLI.
Additional tests cover linked worktree reads, workspace and sibling write
rules, offline npm scripts, SQLite and loopback HTTP. History tests cover
write failures, interrupted sessions, concurrent writers and retention. The metadata
catalog and per-checkout settings are described in
[README.md](README.md#local-aws-reads-on-macos). A hosted agent conversation,
live role permissions, general SDK enforcement and tamper-resistant audit
remain unverified for this path.

The Docker prototype explored data minimization and has been removed. A local macOS
smoke test on 2026-12-21 exercised host STS identity, ECS cluster and service
inventory, a selected service, denied ListTasks, and a one-minute refresh
with the agent container offline. Both agent binaries reported versions.
No IAM changes were made. This did not verify a hosted model session.
Do not rerun live AWS tests as part of routine offline development.

The probe described in DESIGN.md was a temporary feasibility experiment.
The repository does not ship SRT. The project still uses Go. Keep that
choice unless TypeScript materially simplifies integration. Evaluate the
simplest self-contained distribution before adopting a second runtime.
