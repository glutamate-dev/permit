// Package policy defines the data shared by provider compilers, previews,
// approvals and evidence. It has no access to credentials, files or clients.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

type Effect string

const (
	Allow   Effect = "allow"
	Review  Effect = "review"
	Deny    Effect = "deny"
	Invalid Effect = "invalid"
)

type Ref struct {
	ID       string `json:"rule"`
	Revision int    `json:"revision"`
	Source   string `json:"source"`
}

func Builtin(id string, revision int) Ref {
	return Ref{ID: id, Revision: revision, Source: "built-in"}
}

var identifier = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,95}$`)

func (r Ref) Valid() bool {
	return identifier.MatchString(r.ID) && r.Source == "built-in" && r.Revision > 0
}

// Scope is safe to show in a preview. Host paths, full account IDs, role
// identities, endpoints, credentials and client arguments have no place here.
type Scope struct {
	Source     string `json:"source"`
	// Preset names the retired selection of reads. Only older approvals and
	// history contain it.
	Preset     string `json:"preset,omitempty"`
	Region     string `json:"region,omitempty"`
	Cluster    string `json:"ecsCluster,omitempty"`
	Account    string `json:"accountSuffix,omitempty"`
	RolePinned bool   `json:"rolePinned,omitempty"`
}

type Option struct {
	Name     string `json:"name"`
	Optional bool   `json:"optional,omitempty"`
	Limit    string `json:"limit,omitempty"`
	Resource bool   `json:"resource,omitempty"`
}

// Rule is the reviewable, machine-readable part of a provider definition.
// The provider also owns the executable validation and projection.
type Rule struct {
	Ref
	Action     string   `json:"action"`
	Group      bool     `json:"group,omitempty"` // Action names a group. The provider decides what belongs to it.
	Effect     Effect   `json:"effect"`
	Capability string   `json:"capability"`
	Requires   []string `json:"requires,omitempty"`
	Options    []Option `json:"options,omitempty"`
	Limits     []string `json:"limits,omitempty"`
	Fields     []string `json:"fields,omitempty"`
	Names      []string `json:"nameFields,omitempty"`
	Example    string   `json:"example"`
	Blocked    string   `json:"blockedExample"`
}

// Covers reports whether this rule can decide the named action.
func (r Rule) Covers(action string) bool { return r.Group || r.Action == action }

const Schema = 1

// A Snapshot contains only the effective rules. An absent rule never
// authorizes an operation. Exclusions explain explicit operator limits.
type Snapshot struct {
	Schema   int      `json:"schema"`
	Scope    Scope    `json:"scope"`
	Rules    []Rule   `json:"rules"`
	Excluded []string `json:"excluded,omitempty"`
	// Scopes separates the limits of reads and change proposals when a
	// session has both. Otherwise Scope alone describes it.
	Scopes map[string]Scope `json:"scopes,omitempty"`
}

// ScopeOf returns the limits that apply to one provider.
func (s Snapshot) ScopeOf(provider string) Scope {
	if scope, ok := s.Scopes[provider]; ok {
		return scope
	}
	return s.Scope
}

func Effective(scope Scope, rules ...Rule) Snapshot {
	rules = slices.Clone(rules)
	slices.SortFunc(rules, func(a, b Rule) int { return strings.Compare(a.ID, b.ID) })
	return Snapshot{Schema: Schema, Scope: scope, Rules: rules}
}

func (s Snapshot) Lookup(id string) (Rule, bool) {
	if slices.Contains(s.Excluded, id) {
		return Rule{}, false
	}
	for _, r := range s.Rules {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}

// Digest identifies the effective rules and public scope across host and
// session views. Presentation details are omitted. The host separately
// binds the exact account, role and configuration in the saved approval.
func (s Snapshot) Digest() string {
	s.Scope.Source, s.Scope.Account, s.Scope.RolePinned = "", "", false
	scopes := make(map[string]Scope, len(s.Scopes))
	for name, scope := range s.Scopes {
		scope.Source, scope.Account, scope.RolePinned = "", "", false
		scopes[name] = scope
	}
	s.Scopes = scopes
	raw, err := json.Marshal(s)
	if err != nil {
		panic(err)
	} // only JSON data types above
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

type Difference struct {
	ID     string `json:"rule"`
	Kind   string `json:"change"`
	Before *Rule  `json:"before,omitempty"`
	After  *Rule  `json:"after,omitempty"`
}

func Diff(accepted, current Snapshot) []Difference {
	diffs := []Difference{}
	for _, old := range accepted.Rules {
		now, ok := current.Lookup(old.ID)
		if !ok {
			diffs = append(diffs, Difference{ID: old.ID, Kind: "removed", Before: &old})
			continue
		}
		a, _ := json.Marshal(old)
		b, _ := json.Marshal(now)
		if !bytes.Equal(a, b) {
			diffs = append(diffs, Difference{ID: old.ID, Kind: "changed", Before: &old, After: &now})
		}
	}
	for _, r := range current.Rules {
		if _, ok := accepted.Lookup(r.ID); !ok {
			diffs = append(diffs, Difference{ID: r.ID, Kind: "added", After: &r})
		}
	}
	slices.SortFunc(diffs, func(a, b Difference) int { return strings.Compare(a.ID, b.ID) })
	return diffs
}
