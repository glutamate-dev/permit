package cli

const ConsoleUsage = `Permit  ·  Plan, check and audit AWS access

  permit                       Open the console in a terminal
  permit console               Browse reads, launch agents and review activity
  permit access                See and switch what agents may do here
  permit access on|off ID...   Applies to running sessions at the next request
  permit setup                 Reuse a saved AWS scope or configure a new one
  permit setup --project       Review and bind .permit.json to this checkout
  permit rules --project [--diff] [--json]  Preview shared AWS rules offline
  permit setup --scan [--json] Preview profiles from ~/.aws/config offline
  permit plan [DIR] [--reason TEXT] [--var-file FILE] [--json]
                               Plan OpenTofu changes in a sandbox
  permit apply PLAN [--profile NAME]
                               Review and apply one plan. Only for a person
  permit changes help          Propose and review ECS changes
  permit doctor                Check tools, scope, identity and denial rules
  permit status [--since 24h] [--events | --request ID] [--json]
                               Summarize recent local broker sessions
  permit reconcile [--since 7d] [--focus] [--pipeline ROLE,...] [--json]
                               Compare CloudTrail with Permit's own changes
  permit inspect SERVICE OPERATION [OPTIONS]
                               Run one filtered read and print JSON
  permit rules [--diff] [--json]  Review effective or changed rules
  permit explain [--json] REQUEST  Preview a decision offline
  permit codex|claude|sh       Launch with whatever access is switched on
  permit local codex|claude|sh [task]
  permit shell-init --local|--aws
                               Print Bash/Zsh functions for native sessions

Native sessions require macOS and an AWS CLI v2 profile.
Only requests sent to Permit are mediated. Restrict host permissions independently.
`
