package tofu

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/glutamate-dev/permit/internal/aws/mask"
)

// configuration tells where the values of a plan come from.
type configuration struct {
	Providers map[string]any `json:"provider_config"`
	Root      struct {
		Outputs   map[string]struct{ Expression any } `json:"outputs"`
		Resources []struct {
			Address     string
			Expressions any
		} `json:"resources"`
	} `json:"root_module"`
}

// resource finds the expressions behind one instance. Values inside a module
// come through its arguments, which are not traced.
func (c configuration) resource(address string) any {
	if strings.HasPrefix(address, "module.") {
		return nil
	}
	address = withoutKeys(address)
	for _, r := range c.Root.Resources {
		if r.Address == address {
			return r.Expressions
		}
	}
	return nil
}

// own reports whether the files in the checkout alone decide a value. OpenTofu
// can be told to drop its secret marks and to encode a value, so for agents
// only its origin counts and never its look.
func own(origin any, path string) bool {
	node := origin
	for _, step := range append(steps(path), "") {
		switch n := node.(type) {
		case map[string]any:
			if _, ok := n["constant_value"]; ok && len(n) == 1 {
				return true
			}
			if refs, ok := n["references"].([]any); ok && len(n) == 1 {
				return len(refs) > 0 && !slices.ContainsFunc(refs, func(ref any) bool {
					name, _ := ref.(string)
					return !strings.HasPrefix(name, "var.")
				})
			}
			node = n[step]
		case []any:
			i, err := strconv.Atoi(step)
			if err != nil || i < 0 || i >= len(n) {
				return false
			}
			node = n[i]
		default:
			return false
		}
	}
	return false
}

func steps(path string) []string {
	return strings.FieldsFunc(path, func(r rune) bool { return r == '.' || r == '[' || r == ']' })
}

// settings describes each provider block that sets anything.
func (c configuration) settings() []string {
	var out []string
	for _, key := range sortedKeys(c.Providers) {
		p, _ := c.Providers[key].(map[string]any)
		expressions, _ := p["expressions"].(map[string]any)
		if len(expressions) == 0 {
			continue
		}
		name := key
		if parts := flatten("", expressions); len(parts) > 0 {
			name += " · " + strings.Join(parts, " · ")
		}
		out = append(out, clean(name))
	}
	return out
}

func flatten(path string, node any) []string {
	switch n := node.(type) {
	case map[string]any:
		if value, ok := n["constant_value"]; ok && len(n) == 1 {
			shown, err := masked(map[string]any{path: value}, nil)
			if err != nil {
				return []string{path + " " + mask.Text}
			}
			return []string{path + " " + show(shown.(map[string]any)[path])}
		}
		if refs, ok := n["references"].([]any); ok && len(n) == 1 {
			return []string{path + " from " + fmt.Sprint(refs...)}
		}
		var out []string
		for _, k := range sortedKeys(n) {
			out = append(out, flatten(join(path, k), n[k])...)
		}
		return out
	case []any:
		var out []string
		for i, item := range n {
			out = append(out, flatten(join(path, json.Number(strconv.Itoa(i))), item)...)
		}
		return out
	}
	return nil
}

// Hidden stands for a value that an agent does not get to see.
const Hidden = "(hidden from agents)"

// ForAgent returns what an agent may see. It could otherwise write a
// configuration that reads a secret and prints it in the plan.
func (p Plan) ForAgent() Plan {
	limit := func(changes []Change, keys bool) []Change {
		var out []Change
		for _, c := range changes {
			if keys {
				c.Address, c.Moved = address(c.Address), address(c.Moved)
			}
			c.Fields = slices.Clone(c.Fields)
			for i, f := range c.Fields {
				f.Path = fieldPath(f.Path)
				if f.Before != "" {
					f.Before = Hidden
				}
				if f.After != "" && !f.Own && !f.Unknown {
					f.After = Hidden
				}
				f.Masked = strings.Contains(f.After, mask.Text)
				c.Fields[i] = f
			}
			c.Fields = slices.CompactFunc(c.Fields, func(a, b Field) bool { return a == b })
			out = append(out, c)
		}
		return out
	}
	drift := make([]string, 0, len(p.Drift))
	for _, a := range p.Drift {
		drift = append(drift, address(a))
	}
	return Plan{Changes: limit(p.Changes, true), Outputs: limit(p.Outputs, false), Drift: slices.Compact(drift)}
}

// address replaces instance keys, which can be computed as well.
func address(a string) string {
	if short := withoutKeys(a); short != a {
		return short + "[…]"
	}
	return a
}

var plainKey = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// fieldPath cuts a path at the first key that is not an ordinary attribute
// name, such as an entry of a computed map.
func fieldPath(path string) string {
	parts := steps(path)
	if len(parts) == 0 {
		return ""
	}
	if !plainKey.MatchString(parts[0]) {
		return "…"
	}
	if len(parts) > 1 {
		return parts[0] + "…"
	}
	return parts[0]
}
