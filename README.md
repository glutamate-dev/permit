# Permit

Review what Claude Code and Codex requested across sessions. Start with the
local observer. The optional AWS container experiment is separate.

Read the [design decisions](DESIGN.md) and [roadmap and next session handoff](ROADMAP.md).

## Inspect a session locally

With Go 1.24+ installed, run the synthetic example from this checkout.

```sh
go build .
./permit observe testdata/example.jsonl
```

Replace the example with one or more explicitly selected local JSONL files.
No Docker, AWS login, agent installation or network connection is needed
for observation. No session discovery, uploads or history database.
Use a trusted local file. Permit reads entire records, including sensitive data
they may contain, in memory. Lines over 16 MiB stop the import.

The timeline recognizes Claude assistant Bash tool requests and Codex
response_item exec_command calls. It shows UTC timestamps and a small set of
fixed labels. It does not print raw arguments, prompts or output. The AWS
count uses the first whitespace-separated word and can miss wrappers, scripts
and SDKs. Unsupported record types are skipped. Repeated inputs are counted
again. Tool requests do not establish successful execution or infrastructure
changes. This preview has only been checked against synthetic transcripts.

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
