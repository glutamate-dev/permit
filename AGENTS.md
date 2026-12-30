# Working on Permit

Read [DESIGN.md](DESIGN.md) for intent and [ARCHITECTURE.md](ARCHITECTURE.md)
for the source map. The root builds one Go executable. Its entry point also
dispatches the `aws` alias.

- Permit covers AWS only. [ROADMAP.md](ROADMAP.md) has the order of work.
- Start a permission change in the AWS Go rules. Use `internal/access`
  for composition, `internal/policy` for shared values and `internal/changes`
  for approval and recovery decisions. Update revisions and examples together.
- Keep host operations under `internal/broker`. Follow a read through
  `TestServiceBatches` or an approval through `TestMixedChangeTrace`.
  Exercise denial, uncertainty and recording failure alongside success.
- Keep raw arguments, credentials, logs and response bodies out of
  evidence. Add tests for approved names and rejected inputs whenever
  recording another name. Use synthetic data for fixtures.
- Run `go test -race -count=1 ./...` and `go vet ./...`. The macOS native
  suite uses `go build .` followed by
  `PERMIT_TEST_NATIVE=1 go test -race -count=1 -run '^TestNative' ./internal/broker/...`.
  Use `PERMIT_TEST_BINARY` for an alternate absolute binary path.
- Update [README.md](README.md) for operator-visible behavior. Say plainly
  what a guarantee does not cover.
