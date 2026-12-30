# Working on Permit

One workflow: install once, every Claude Code and Codex session is protected, the
agent reads, asks, and a person approves. Keep it that small. Permit covers AWS
only.

| Package | |
| --- | --- |
| `internal/aws` | Decides on a command. `Settings.Decide` is the only place that does |
| `internal/aws/commands` | Catalog of all AWS commands, made by `generate` |
| `internal/tofu` | Reads OpenTofu plans |
| `internal/request` | What an agent can ask for, and its states |
| `internal/guide` | Everything that agents are told |
| `internal/store` | Settings, requests and history on disk |
| `internal/ipc` | File exchange between sandboxed commands and the helper |
| `internal/broker` | Everything that uses the AWS login |
| `internal/session` | Starts the real programs, with the sandbox for Claude |
| `internal/install` | `permit on` and `permit off` |
| `internal/cli` | Commands and the review screen |

- Treat every request from the exchange as one from an agent. Only the person's
  terminal calls `Host.Approve`, and it reads the private store directly.
- Text for agents belongs in `internal/guide` or in a refusal with a next step. A
  test compares the examples with `Decide`.
- Never repeat a change after a lost answer. Call it unclear.
- Keep credentials, answers and the options of reads out of the history. Approved
  commands go through `guide.Line`, which masks secrets.
- `permit off` must leave every file as it was.
- Test refusals, unclear results and failed history along with success. Use
  synthetic data.
- Run `go vet ./...` and `go test -race -count=1 ./...`. On macOS, also run
  `PERMIT_TEST_NATIVE=1 go test -race -count=1 ./internal/broker/...`.
- Update the README for what people see. Say plainly what is not covered.
