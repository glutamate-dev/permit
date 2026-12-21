# Permit

Explore AWS diagnostics with Claude Code or Codex in a disposable container.
This first experiment serves a snapshot of **one ECS service** to the stock AWS CLI.
It makes no live AWS calls. There is no live authorization or approval system yet.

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
  dropped capabilities, no new privileges and no host mounts. It passes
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
the launcher and image after editing main.go. Licensed under MIT.
