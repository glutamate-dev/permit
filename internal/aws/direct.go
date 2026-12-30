package aws

import (
	"strings"

	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/policy"
)

// A person who uses aws through the wrapper keeps their own rights. Permit
// records each command and asks before a change.
const (
	DirectRun    = "aws.direct.run"
	DirectChange = "aws.direct.change"
)

func DirectRules() policy.Snapshot {
	limits := []string{"for a person at a terminal", "a guardrail that other programs can bypass"}
	return policy.Effective(policy.Scope{Source: "session"},
		policy.Rule{Ref: policy.Builtin(DirectRun, 1), Action: "aws commands", Group: true, Effect: policy.Allow, Capability: "aws.direct",
			Limits: limits, Example: "aws rds describe-db-instances", Blocked: "aws --cli-auto-prompt"},
		policy.Rule{Ref: policy.Builtin(DirectChange, 1), Action: "aws changes", Group: true, Effect: policy.Allow, Capability: "aws.direct",
			Limits: append(limits, "asks for a confirmation"), Example: "aws ecs stop-task", Blocked: "aws ecs stop-task without a confirmation"})
}

// DirectAction is the only part of a command line that may enter history.
func DirectAction(c commands.Command) string {
	words := strings.Fields(c.Name)
	if c.Class == commands.Unknown || len(words) == 0 {
		return "unknown"
	}
	return strings.Join(words[:min(len(words), 2)], " ")
}

// DirectDecision records what a person ran. A non-nil err means that they
// did not confirm.
func DirectDecision(c commands.Command, err error) policy.Decision {
	id, reason := DirectRun, "Run by a person at a terminal"
	if c.Class.Changes() {
		id, reason = DirectChange, "Confirmed by a person at a terminal"
	}
	d := policy.Decide(policy.Builtin(id, 1), DirectAction(c), "aws.direct."+string(c.Class), reason, err)
	d.Scope = &policy.Scope{Source: "session"}
	return d
}
