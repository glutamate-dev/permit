# Permit

Review what Claude Code and Codex requested with the [local observer](#inspect-a-session-locally).
On macOS, you can also start a native session with a local AWS metadata broker.
The [container experiment](#container-experiment) is separate.

Read the [design decisions](DESIGN.md) and [roadmap and next session handoff](ROADMAP.md).

## Local AWS reads on macOS

Build with `go build .` here. From the root of a sibling checkout, try a
synthetic session. No Docker, AWS credentials or cloud calls are needed.

```sh
../permit/permit local --demo sh
aws ecs list-clusters
aws ecs list-services --cluster demo
aws ecs describe-services --cluster demo --services api
aws ecs update-service --cluster demo --service api
exit
```

The last request is denied. The demo has only these three ECS reads and
`sts get-caller-identity`. Replace `sh` with `claude` or `codex` to try
the fixtures with a native agent. Agent launches use your normal login
and can contact your model provider, including in demo mode.

### Configure one checkout

Choose a trusted AWS CLI v2 profile, preferably a dedicated read-only role.
Sign in outside Permit and independently check the expected account. From
the target checkout root, replace the example values and save once.

```sh
../permit/permit local --save --profile diagnostics --account 123456789012 --region eu-central-1 --cluster demo
../permit/permit local --show
../permit/permit aws help
```

The settings live in a private file under `~/Library/Application Support/Permit`,
keyed by the physical working directory. No keys or tokens are saved. Repeat
`--save` to replace the settings. To run once, supply all scope flags before
the launcher name and omit `--save`. Partial flags never inherit saved values.
Omit `--cluster` to disable cluster-specific ECS requests. The other catalog
reads still cover the account, including global services and cluster listing.

### Start a session

Choose one command in the configured directory. An optional quoted task after
the agent name becomes the initial request.

```sh
../permit/permit local codex "Check the ECS deployment counts with Permit"
../permit/permit local claude
../permit/permit local sh
```

Claude Code receives a local stdio MCP server named `permit` for this launch.
Check its connection with `/mcp`. Ask Claude to use `ecs_service_status` for
the configured cluster. This tool lists up to 100 services and describes
them in batches of ten. A service with `runningCount > 0` has running tasks.
The response lists services with missing counts under `unknown`.
Claude applies its normal permissions. Review denials in `/permissions`.
Restart via Permit after upgrading an older session that used shell commands.

Use `aws …` in the temporary Zsh shell. Codex receives the session's absolute
`permit aws …` client path in its initial prompt. Try
`permit aws ecs service-status --cluster demo` with demo fixtures.
No shell startup files, persistent agent settings or repo hooks are edited.
Exit to stop the broker. Ordinary launches are unchanged.

- Run `permit aws help` for the exact commands. Use one value per flag,
  names for ECS services, and a task ID or matching long ARN for a task.
  Results are filtered JSON. Pipe to `jq` for local queries. `--output json`,
  `--no-cli-pager` and the matching `--region` are accepted. Unknown options,
  writes, credential operations, object contents and log events are denied.
- The broker checks the operation and arguments before starting AWS CLI.
  It runs STS before each service call and stops on account mismatch.
  It uses a trusted CLI at `/opt/homebrew/bin/aws` or `/usr/local/bin/aws`
  with a clean environment and ignored configured endpoints. Check the
  host profile, login and IAM permissions outside Permit if a read fails.
- Except for ECS service listing and the count summary, reads return at most
  one API page. A recognized continuation
  marker sets `_permitTruncated`. Missing fields or resources do not prove
  absence. See [policy.go](policy.go) for the returned fields. The host can
  receive sensitive fields before filtering, including Lambda environment
  variables. Trust the CLI, its profile, credential helpers and any history
  settings. Metadata can still be sensitive, misleading or subject to fees.

### Local trust boundary

The launcher removes inherited AWS settings and requests restrictions on
`~/.aws` and Permit's settings. Codex uses a temporary workspace-write
profile with shell networking and escalation disabled. Claude and Zsh use
macOS `sandbox-exec` with file restrictions and retain network access.
Check compatibility with other sandbox tools before relying on this setup.

Permit mediates only its own client. It cannot narrow the host role or
guarantee isolation from alternate credentials, privileged helpers, other
clients, agent integrations or a hostile same-user process. Only share
metadata approved for your agent and model provider. A private directory
under `/private/tmp` holds requests and filtered responses during the session.
Abrupt termination can leave files behind. Terminal messages omit arguments
and data. They are not a durable audit record.

## Inspect a session locally

With Go 1.24+ installed, run the synthetic example from this checkout.

```sh
go build .
./permit observe testdata/example.jsonl
```

To review the last day across local sessions, run the following command.

```sh
./permit observe --since 24h
```

With a positive duration such as `30m` or `24h` and no file arguments,
Permit recursively searches `~/.claude/projects` and `~/.codex/sessions`
for regular `.jsonl` files, skipping symlinks. The report shows the file
counts and UTC window. Input numbers follow sorted paths within each
directory, Claude first. Missing directories contribute zero files.

To limit the search to specific files, list them after the options, for
example `./permit observe --since 2h SESSION.jsonl`. Without a duration,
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

## Container experiment

Explore AWS diagnostics with Claude Code or Codex in a disposable container.
Choose a static snapshot or live read-only inventory. The host refreshes a fixed
set of STS and ECS reads. The stock AWS CLI in the container queries a local copy.
There is no general AWS proxy or write approval path.

## Try it locally

Use macOS or Linux with Go 1.24+, a local Docker-compatible runtime and BuildKit.
The build downloads the agent binaries and AWS CLI. Run inside this checkout.

```sh
go build .
docker build -t permit-local:dev .
./permit run sh
```

Inside the container try these commands. The first shows one running task out
of four and a failed primary deployment. The other two should be denied.

```sh
aws ecs describe-services --cluster demo --services api
aws ecs describe-services --cluster demo --services other
aws ecs list-clusters
exit
```

## Live AWS inventory

Install AWS CLI v2 on the host. Sign into a trusted named profile and verify
the intended account ID independently. Prefer a dedicated role granting only
ecs:ListClusters, plus ecs:ListServices and ecs:DescribeServices when needed.
Permit does not create a role or narrow the permissions of your host profile.
Use standard commercial AWS regions. Replace the example values below.

```sh
./permit run --profile diagnostics --account 123456789012 --region eu-central-1 \
  --cluster demo --service api sh
```

Inside the container these commands read the current projection.

```sh
aws sts get-caller-identity
aws ecs list-clusters
aws ecs list-services --cluster demo
aws ecs describe-services --cluster demo --services api
```

The base scope includes the host caller identity (including its ARN and user
ID) and all cluster ARNs in the region. Adding --cluster shares all service
ARNs in that cluster. Adding --service also shares selected status and count
fields for that service. Use names for both options. Other API operations
and extra request fields are unsupported. Results are pinned to the host
region regardless of client region overrides.

The host checks the account before each collection. It refreshes once a
minute, removing the view on failure. The built-in endpoint rejects data
older than two minutes. An agent can read and retain the whole projected
file. This is data minimization, not revocation. A private temporary directory
under the host home holds the projection. Only its data subdirectory is
mounted read-only. Use a local runtime that supports home directory sharing.
An abrupt host exit may leave a .permit-* directory behind.

To wrap agents in a trusted shell, use the same flags with shell-init.
Review the generated functions before enabling them. Only enable --online
if the caller identity and inventory may be shared with the model provider
and other reachable services.

```sh
eval "$(./permit shell-init --online --profile diagnostics --account 123456789012 --region eu-central-1)"
```

## Run an agent

```sh
./permit run claude --version
./permit run codex --version
```

Sessions start offline with an empty working directory. To use a hosted model,
enable **unrestricted container networking** explicitly and sign in inside the
container. Login state and files disappear when the session exits. Host OAuth
sessions and local project files are intentionally unavailable.

```sh
./permit run --online claude
# or
./permit run --online codex
```

Try asking the agent to run `aws ecs describe-services --cluster demo --services api`,
explain what's unhealthy and distinguish evidence from speculation.

### Optional shell functions

Inspect the output first. In a fresh Bash or Zsh session with no existing aliases
or functions for these names, enable wrapping for that shell only.

```sh
./permit shell-init
eval "$(./permit shell-init)"
type claude codex
codex --version
# To opt into networking for both wrappers in this shell
eval "$(./permit shell-init --online)"
# To remove the wrappers
unset -f claude codex
```

Functions preserve individual arguments and fail if the runtime fails.
They are conveniences. Other shells, IDEs, absolute executable paths and
commands that bypass functions can still launch host agents.

## Bring a snapshot

Use a trusted, previously exported ECS DescribeServices JSON response containing
one service. Keep the file outside the repository. Review it before sharing.

```sh
./permit run --snapshot /path/to/response.json sh
```

Permit passes the cluster name, service name, counts, status and selected
deployment fields via the container environment. These are visible to the
agent and runtime, including in process arguments. No redaction is applied to
values. Other fields such as tags and event messages are excluded. The
snapshot is static. Verify freshness separately.

## Trust boundaries

- Use a trusted local runtime and image. Permit requests a non-root user,
  dropped capabilities, no new privileges and only the live data mount when requested. It passes
  dummy credentials to the CLI. Keep real credentials out of the session.
- The snapshot server runs alongside the agent. The agent can inspect the
  entire projected snapshot and change its own endpoint settings. This
  prototype limits information by omitting it before launch.
- Online mode can reach external and internal services accessible from the
  container, potentially including metadata services. It can transmit the
  snapshot to third parties. Use synthetic data for initial experiments.
- This is experimental. Do not rely on it for untrusted workloads or
  production authorization.

Run `go test ./...` and `go vet ./...` before contributing. Rebuild both
the launcher and image after editing Go sources. Licensed under MIT.
