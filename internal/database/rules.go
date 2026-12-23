package database

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/policy"
)

func (g Grant) Rules(source string) policy.Snapshot {
	kind := string(g.Kind())
	scope := policy.Scope{Source: source, Grant: g.Name, Region: g.AWS.Region, Database: g.Database}
	var columns []string
	relations := slices.Sorted(maps.Keys(g.Views))
	for _, relation := range relations {
		columns = append(columns, relation+" ("+strings.Join(g.Views[relation], ", ")+")")
	}
	example := "schema.table"
	if len(relations) > 0 {
		example = relations[0]
	}
	return policy.Effective(scope,
		policy.Rule{
			Ref: policy.Builtin(kind+".scope", 1), Action: kind + " scope",
			Capability: kind + ".scope", Effect: policy.Allow,
			Fields:  []string{"relations", "columns"},
			Example: "permit " + kind + " scope", Blocked: "permit " + kind + " scope other",
		},
		policy.Rule{
			Ref: policy.Builtin(kind+".query", 1), Action: kind + " query",
			Capability: kind + ".select", Effect: policy.Allow,
			Requires: []string{"pinned role", "pinned database resource", "read-only transaction"},
			Limits: []string{
				"one read-only query on one approved relation",
				fmt.Sprintf("up to %d rows and %d columns", MaxRows, MaxColumns),
				fmt.Sprintf("up to %d input bytes and %d KiB of results", MaxSQL, MaxResultBytes>>10),
			},
			Fields: columns, Names: []string{"relation"},
			Example: "SELECT count(*) FROM " + example, Blocked: "DELETE FROM " + example,
		},
	)
}

type Query struct {
	Statement string
	Relation  string
}

func (g Grant) Compile(args []string, source string) (Query, policy.Decision) {
	kind := string(g.Kind())
	action, id := "unknown", kind+".unknown"
	var query Query
	var err error
	switch {
	case slices.Equal(args, []string{kind, "scope"}):
		action, id = kind+" scope", kind+".scope"
	case len(args) == 3 && args[0] == kind && args[1] == "query":
		action, id = kind+" query", kind+".query"
		db := ""
		if g.Kind() == MySQL {
			db = g.Database
		}
		query, err = g.Views.compile(args[2], db)
	default:
		err = policy.Denied("This session only permits " + kind + " reads. Run permit " + kind + " help")
	}
	decision := g.Rules(source).Resolve(id, action, "Read within the approved relations, columns and query limits", err)
	if decision.Effect != policy.Allow {
		return Query{}, decision
	}
	return query, decision
}
