package cli

const ConsoleUsage = `Permit  ·  Scoped reads and approved changes for coding agents

  permit                       Open the console in a terminal
  permit console               Browse reads, launch agents and review activity
  permit access                See and switch what agents may do here
  permit access on|off ID...   Applies to running sessions at the next request
  permit setup                 Reuse a saved AWS scope or configure a new one
  permit setup --project       Review and bind .permit.json to this checkout
  permit rules --project [--diff] [--json]  Preview shared AWS rules offline
  permit setup --scan [--json] Preview profiles from ~/.aws/config offline
  permit changes help          Propose and review Kubernetes and ECS changes
  permit kubectl help          Inspect workloads and opt into bounded pod logs
  permit git help              Push approved branches with commits signed on the host
  permit mysql help            Delegate SELECTs on RDS or Aurora MySQL
  permit redshift help         Delegate bounded analytics on a provisioned cluster
  permit doctor                Check tools, scope, identity and denial rules
  permit status [--since 24h] [--events | --request ID] [--json]
                               Summarize recent local broker sessions
  permit inspect SERVICE OPERATION [OPTIONS]
                               Run one filtered read and print JSON
  permit rules [--diff] [--json]  Review effective or changed rules
  permit explain [--json] REQUEST  Preview a decision offline
  permit policy --region NAME [--preset NAME] [--cluster NAME] [--deny IDS]
                               Print an IAM policy template for review
  permit codex|claude|sh       Launch with whatever access is switched on
  permit local codex|claude|sh [task]
  permit shell-init --local
                               Print Bash/Zsh functions for native sessions

Native sessions require macOS. Access needs a trusted kubectl context, AWS CLI v2 profile or Git login.
Only requests sent to Permit are mediated. Restrict host permissions independently.
`
