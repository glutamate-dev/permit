package access

import (
	"strings"
	"unicode"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/policy"
)

// Explanation contains a decision and public response metadata only.
// It cannot be dispatched. Previewing a request issues no permission.
type Explanation struct {
	policy.Decision
	Limits  []string `json:"limits,omitempty"`
	Names   []string `json:"nameFields,omitempty"`
	Offline bool     `json:"offline"`
	Actions []string `json:"iamActions,omitempty"`
	Fields  []string `json:"fields,omitempty"`
}

func Explain(r Request) Explanation {
	e := Explanation{Decision: r.Decision, Offline: true, Fields: r.rule.Fields, Limits: r.rule.Limits, Names: r.rule.Names}
	if r.AWS != nil && r.Decision.Effect == policy.Allow {
		e.Actions = r.rule.Requires
		e.Names = aws.RecordedNames(r.AWS.Key())
	}
	return e
}

// Replies cross a client-writable directory. Do not display malformed
// metadata, terminal escapes, or host-only account and role hints.
func (e Explanation) ValidReply(action string) bool {
	if !e.Offline || e.PolicyDigest == "" || !e.Decision.Valid() || e.Scope == nil || e.Scope.Source != "session" ||
		e.Scope.Account != "" || e.Scope.RolePinned || e.Reason == "" || (action != "" && action != e.Action) {
		return false
	}
	for _, r := range e.Action + e.Reason + strings.Join(e.Actions, "") + strings.Join(e.Fields, "") + strings.Join(e.Limits, "") + strings.Join(e.Names, "") {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	if e.Effect == policy.Allow && strings.HasPrefix(e.ID, "aws.") {
		return len(e.Actions) > 0 && len(e.Fields) > 0
	}
	if e.Effect == policy.Allow || e.Effect == policy.Review {
		return len(e.Actions) == 0
	}
	return len(e.Actions) == 0 && len(e.Fields) == 0 && len(e.Limits) == 0 && len(e.Names) == 0
}
