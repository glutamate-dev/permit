# Permit roadmap

Updated 2026-12-30. [DESIGN.md](DESIGN.md) explains the decisions and
[README.md](README.md) covers what works now. Each milestone leaves a working
tool.

| # | Milestone | Result | Status |
| --- | --- | --- | --- |
| 1 | Focus | AWS only. Existing reads and ECS changes still work | Done |
| 2 | `permit reconcile` | A read-only CloudTrail report on who changed what and how | Done |
| 3 | Every `aws` command | Parser, classes, masking and a wrapper for any shell | Done, with follow-ups below |
| 4 | OpenTofu | Confined plan and apply, bound to one approval | In progress |
| 5 | One-off operations | `permit propose`, starting with ECS restart and scale | |
| 6 | Rules and evidence | Checks on planned values and an export for auditors | |

## 2 · Reconcile with CloudTrail

This tests the idea before anything is built on it. **If almost nothing
changes outside OpenTofu, rethink the rest.**

The first live run showed that people, pipelines and agents do change AWS
outside OpenTofu, so the plan stands.

- Query changes only. CloudTrail allows two lookups per second for each
  account and region, and keeps 90 days.
- Sort changes by origin (agent, person, OpenTofu, console, SDK or service)
  and into *planned*, *unplanned* and *missing*.
- CloudTrail keeps the ID set through `AWS_SDK_UA_APP_ID`. Every request
  carries `permit`. Next, tag each write with its change set. Until then,
  matches by service, cluster and time are *likely*.
- CloudTrail also keeps the AWS CLI's coding agent marker.
- A busy account records more automated changes than the lookup can read.
  `--focus` looks up selected operations. Reading a trail's own log files
  would cover everything.
- A live run needs the operator's consent and a profile. Develop with
  synthetic events for each kind of caller, paging, throttling and gaps.

## 3 · Every `aws` command

Done: the catalog of all commands, a strict parser, masking, `permit explain`
for any command, an `aws` wrapper for any shell and one rule for all reads in
place of presets and field projections. A first live run of 70 reads found no
unmasked secret and no needless refusal.

- Connect changes that a person confirmed in the wrapper with CloudTrail, so
  that `permit reconcile` can list them as planned.
- Review the other fields that AWS marks as sensitive as a whole, such as
  Bedrock flow definitions.
- Limit a session to selected services, if the IAM role turns out to be too
  coarse for that.
- Compare the parser with the real CLI offline, using
  `--generate-cli-skeleton`, whenever the catalog changes.

## 4 · OpenTofu

Done: `permit plan` and `permit apply` in an ordinary shell. OpenTofu runs on a
private copy in a sandbox that reaches only AWS. Tests cover external programs,
`local-exec`, reading other files, changed providers and backends, a hostile
provider, stale plans and a partial apply, with a stand-in for AWS. A first live
run created and deleted one log group.

- Offer `permit plan` inside sessions. A plan takes longer than one request of
  the file exchange allows, so it needs a queue.
- Review plans in the console.
- Name targets in `.permit.json` and require committed files for protected ones.
- Connect the plan ID in CloudTrail's user agent with `permit reconcile`.
- Handle `profile` in provider blocks, which many configurations set.
- Point from an `aws` command to the `.tf` file that manages the resource.

## 5 and 6

- Reuse the ECS readiness checks and rollback for one-off operations.
- Add a hash chain to the history and keep it for 400 days instead of 30.
- Start with a small set of rules that a reviewer can read in one sitting.

## Known gaps

- Live ECS changes, production IAM and a hosted agent conversation are
  unverified. OpenTofu wrote to AWS once, for one log group. Tests use synthetic data and loopback servers.
- Do not run live AWS tests as part of routine offline development.
