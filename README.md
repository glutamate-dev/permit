# Permit

Let Claude Code and Codex work with AWS without giving them your login.

- **Reads run directly.** The agent uses the ordinary `aws` command. Recognized
  secrets in the answers are masked.
- **Changes wait for you.** The agent asks for one exact command or one exact
  OpenTofu plan. You approve it in your terminal, and the agent continues.
- **The agent knows the rules.** Every session starts with what is possible, what
  needs you and how to ask. Each refusal names the next step.

Permit runs on macOS with AWS CLI v2.

## Start

```sh
brew install glutamate-dev/tap/permit
permit on
```

`permit on` shows what it adds before it does anything, and offers to connect an
AWS profile. A profile with a read-only role is best. Then open a new terminal and
use `claude` and `codex` as always. Restart sessions that were already running.

```text
You     Why is staging slow? Fix it if it's simple.
Agent   aws ecs describe-services ...
Agent   permit ask --reason "2 of 4 tasks stuck" -- aws ecs update-service ...
macOS   An agent is waiting for your approval. Run permit in a terminal.
You     permit                    shows the command, account and reason. Press y
Agent   gets the result, checks the service and reports back
```

To uninstall, run `permit off` first and then `brew uninstall permit`. Homebrew
does not remove what `permit on` added.

## Commands

| You | |
| --- | --- |
| `permit` | Answer what is waiting, or see the status |
| `permit log [DAYS]` | What agents read and what you approved |
| `permit on`, `permit off` | Add the protection, or remove all of it |

| Agents | |
| --- | --- |
| `aws ...` | Read AWS as usual |
| `permit guide` | What works right now, what needs you and what never works |
| `permit ask --reason WHY -- aws ...` | Ask for one command |
| `permit plan DIR --reason WHY` | Plan with OpenTofu and ask to apply it |
| `permit wait ID` | Wait for your answer |

## Change what agents may do

Tell the agent, for example "you may read logs from now on". It asks with one of
these, and you confirm it with `permit`. You can also run them yourself.

```sh
permit ask connect staging                    # read with one more AWS profile
permit ask allow "logs filter-log-events"     # read stored content without asking
permit ask deny "iam list-users"              # never run this
```

| Kind of command | |
| --- | --- |
| Reads of settings, status and metrics | Run directly |
| Reads of stored content, such as logs, table rows and messages | Need you, once or for good |
| Changes | Need you each time. Deleting and granting access need a typed word |
| Secrets, logins, `aws s3 cp` and other commands without a service operation | Never |

A request works once and expires after a day. The settings apply to every session.
Your AWS role is the real limit, since Permit cannot give more than it allows.

## OpenTofu

`permit plan` copies the directory, plans in a sandbox that reaches only AWS and
shows you the result. Applying plans again first and stops if anything differs
from what you saw. Agents never see the login or the state.

You approve each directory once, and again when its providers or state location
change. Run `tofu init` there yourself first. If your usual profile is read-only,
the agent can add `--apply-with PROFILE`.

## What protects you, and what does not

- `claude` starts inside a small macOS sandbox that hides `~/.aws` and Permit's own
  files. For Codex, `/etc/codex/requirements.toml` does the same. Git, `gh`,
  package managers and writes outside the project keep working.
- A background helper holds the AWS login. It checks the account and role before
  each use, and nothing runs if the history cannot be written.

**This stops a mistaken or misled agent.** It does not stop one that deliberately
plants code where you will run it, such as in your shell's startup files or in
Homebrew's folders. It also does not cover:

- Logins outside `~/.aws`, such as an `.env` file in a project
- `claude` started by its full path or by an app instead of your shell
- MCP servers of Codex, which run outside its sandbox
- Secrets in ordinary fields, which masking can miss
- What you run yourself. Your own `aws` commands are neither checked nor recorded

**Known limits**

- Codex cannot run inside a protected Claude session, and neither can Claude's own
  sandbox.
- Claude through Amazon Bedrock works only with a Bedrock API key.
- Commands that need the network in Codex use a feature that Codex still calls
  under development. If Codex removes it, such commands fail. The login stays hidden.
- macOS may ask before the helper reads a project in Documents or on the Desktop.

## Data

Everything is in `~/.permit/state`, readable only for you. The history keeps the
name of each read, and each approved command with recognized secrets masked, for
13 months. Requests and their answers are deleted after a week. `permit off`
leaves this folder for you to delete.

## Contributing

[AGENTS.md](AGENTS.md) has the rules and the source map. The
[Homebrew tap](https://github.com/glutamate-dev/homebrew-tap) has the release
steps. Licensed under MIT.
