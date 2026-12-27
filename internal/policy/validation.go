package policy

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

var actionName = regexp.MustCompile("^[a-z0-9][a-z0-9.-]*( [a-z0-9.-]+)?$")

func printable(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

// Valid checks structure without consulting the installed catalog. This
// makes a saved definition reviewable after an upgrade or a rule removal.
func (r Rule) Valid() bool {
	if !r.Ref.Valid() || !actionName.MatchString(r.Action) || !identifier.MatchString(r.Capability) ||
		(r.Effect != Allow && r.Effect != Review) || r.Effect == Review && len(r.Requires) == 0 ||
		r.Example == "" || r.Blocked == "" || !printable(r.Example) || !printable(r.Blocked) {
		return false
	}
	for _, values := range [][]string{r.Requires, r.Limits, r.Fields, r.Names} {
		for _, v := range values {
			if v == "" || !printable(v) {
				return false
			}
		}
	}
	for _, o := range r.Options {
		if !identifier.MatchString(o.Name) || !printable(o.Limit) {
			return false
		}
	}
	return true
}

// ValidScopes checks per-provider limits recorded beside a combined scope.
func ValidScopes(scopes map[string]Scope, source string) bool {
	for name, scope := range scopes {
		if !identifier.MatchString(name) || !scope.Valid() || scope.Source != source {
			return false
		}
	}
	return len(scopes) <= 16
}

func (s Snapshot) Valid() bool {
	if s.Schema != Schema || !s.Scope.Valid() || len(s.Rules) > 512 || !slices.IsSorted(s.Excluded) {
		return false
	}
	if !ValidScopes(s.Scopes, s.Scope.Source) {
		return false
	}
	for i, r := range s.Rules {
		if !r.Valid() || i > 0 && s.Rules[i-1].ID >= r.ID || slices.Contains(s.Excluded, r.ID) {
			return false
		}
	}
	for i, id := range s.Excluded {
		if !identifier.MatchString(id) || i > 0 && id == s.Excluded[i-1] {
			return false
		}
	}
	return true
}
