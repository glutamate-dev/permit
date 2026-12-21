# Permit roadmap and handoff

Updated 2026-12-21. The milestones below are a proposed sequence, not
released versions. See [DESIGN.md](DESIGN.md) for product decisions and
release gates and [README.md](README.md) for what works now.

## Next session · 0.1 Observe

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

   Expect three shell requests, two direct AWS command prefixes and no
   malformed records. The mixed sample is synthetic. Review observe.go and
   observe_test.go before changing the importer.
2. Check both transcript formats against consented, sanitized samples.
   Capture only minimal synthetic reproductions in Git. Cover unsupported
   records, repeated events, incomplete last lines, missing timestamps,
   tool failures and output containing secrets. Establish how to associate
   tool results with requests without printing the raw result.
3. Build the first useful local report. Show a chronological stream across
   sessions and an infrastructure summary by service and operation. Distinguish
   requests, observed results and independently confirmed changes. Never infer
   that a resource changed from command text. Show unsupported or incomplete
   coverage. Test that arbitrary arguments, file paths and control characters
   cannot reach the terminal through untrusted records.
4. Then explore session discovery with a visible scope and time range,
   live hooks, and a terminal view for concurrent sessions. Keep explicitly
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
| 0.4 Review | Grouped plans, asynchronous decisions and retries | Changes match the approved plan. Unrelated work can continue. |
| 0.5 Understand | Cost estimates, recovery checks, policy recommendations | Show assumptions and unknowns. Measure unnecessary prompts and overrides. |

The broader goal is safe delegation across cloud infrastructure, Kubernetes,
databases and external services. AWS comes first. MCP may be a useful
interface, but ordinary shell and SDK calls must be considered independently.

## Prior evidence

The Docker prototype is a reference for data minimization. A local macOS
smoke test on 2026-12-21 exercised host STS identity, ECS cluster and service
inventory, a selected service, denied ListTasks, and a one-minute refresh
with the agent container offline. Both agent binaries reported versions.
No IAM changes were made. This did not verify a hosted model session.
Do not rerun live AWS tests as part of routine offline development.

The probe described in DESIGN.md was a temporary feasibility experiment.
The repository does not ship SRT. The project still uses Go. Keep that
choice unless TypeScript materially simplifies integration. Evaluate the
simplest self-contained distribution before adopting a second runtime.
