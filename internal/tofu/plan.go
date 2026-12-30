// Package tofu interprets OpenTofu plans. It decides what a person and an
// agent get to see and whether two plans make the same changes. It has no
// access to files, programs or the network.
package tofu

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/glutamate-dev/permit/internal/aws/mask"
	"github.com/glutamate-dev/permit/internal/policy"
)

type Action string

const (
	Create  Action = "create"
	Update  Action = "update"
	Replace Action = "replace"
	Delete  Action = "delete"
	Read    Action = "read"
	Forget  Action = "forget"
	// Keep covers resources that only move or join the state.
	Keep Action = "keep"
)

// Unknown stands for a value that AWS decides during the apply. No check may
// treat it as harmless.
const Unknown = "(known after apply)"

// Field is one changed value with secrets masked.
type Field struct {
	Path     string `json:"path"`
	Before   string `json:"before,omitempty"`
	After    string `json:"after,omitempty"`
	Masked   bool   `json:"masked,omitempty"`
	Unknown  bool   `json:"unknown,omitempty"`
	Replaces bool   `json:"forcesReplacement,omitempty"`
	// Own marks a new value that the files of the checkout alone decide.
	Own bool `json:"own,omitempty"`
}

type Change struct {
	Address  string  `json:"address"`
	Action   Action  `json:"action"`
	Moved    string  `json:"movedFrom,omitempty"`
	Imported bool    `json:"imported,omitempty"`
	Fields   []Field `json:"fields,omitempty"`
}

type Plan struct {
	Changes []Change `json:"changes"`
	Outputs []Change `json:"outputs,omitempty"`
	// Drift lists resources that changed outside OpenTofu since its last run.
	Drift []string `json:"changedOutside,omitempty"`
	// Providers lists settings that decide where a change happens, such as
	// another region or role.
	Providers []string `json:"providers,omitempty"`

	exact []byte
}

type values struct {
	Actions         []string       `json:"actions"`
	Before          any            `json:"before"`
	After           any            `json:"after"`
	AfterUnknown    any            `json:"after_unknown"`
	BeforeSensitive any            `json:"before_sensitive"`
	AfterSensitive  any            `json:"after_sensitive"`
	ReplacePaths    [][]any        `json:"replace_paths,omitempty"`
	Importing       map[string]any `json:"importing,omitempty"`
}

type resourceChange struct {
	Address         string `json:"address"`
	PreviousAddress string `json:"previous_address,omitempty"`
	Deposed         string `json:"deposed,omitempty"`
	Mode            string `json:"mode"`
	Provider        string `json:"provider_name"`
	Change          values `json:"change"`
}

var errPlan = errors.New("Permit cannot read this OpenTofu plan. Update Permit or OpenTofu")

// Parse reads the output of "tofu show -json". Anything it does not know is
// an error, since a skipped change would never reach the reviewer.
func Parse(data []byte) (Plan, error) {
	var raw struct {
		FormatVersion   string            `json:"format_version"`
		Errored         *bool             `json:"errored"`
		ResourceChanges []resourceChange  `json:"resource_changes"`
		ResourceDrift   []resourceChange  `json:"resource_drift"`
		OutputChanges   map[string]values `json:"output_changes"`
		Configuration   configuration     `json:"configuration"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if dec.Decode(&raw) != nil || !strings.HasPrefix(raw.FormatVersion, "1.") || raw.Errored == nil {
		return Plan{}, errPlan
	}
	if *raw.Errored {
		return Plan{}, errors.New("OpenTofu could not finish this plan")
	}
	var p Plan
	var exact struct {
		Resources []resourceChange
		Outputs   map[string]values
		Providers map[string]any
	}
	exact.Providers = raw.Configuration.Providers
	p.Providers = raw.Configuration.settings()
	exact.Outputs = map[string]values{}
	slices.SortStableFunc(raw.ResourceChanges, func(a, b resourceChange) int {
		return strings.Compare(a.Address+"\x00"+a.Deposed, b.Address+"\x00"+b.Deposed)
	})
	for _, r := range raw.ResourceChanges {
		c, err := change(r.Address, r.Change, raw.Configuration.resource(r.Address))
		if err != nil || r.Address == "" || r.Mode != "managed" && r.Mode != "data" {
			return Plan{}, errPlan
		}
		c.Moved, c.Imported = clean(r.PreviousAddress), r.Change.Importing != nil
		if c.Action == Keep && c.Moved == "" && !c.Imported {
			continue
		}
		if r.Deposed != "" {
			c.Address += " (left over from a replacement)"
		}
		p.Changes = append(p.Changes, c)
		exact.Resources = append(exact.Resources, r)
	}
	for _, name := range sortedKeys(raw.OutputChanges) {
		c, err := change(name, raw.OutputChanges[name], raw.Configuration.Root.Outputs[name].Expression)
		if err != nil {
			return Plan{}, errPlan
		}
		if c.Action != Keep {
			p.Outputs = append(p.Outputs, c)
			exact.Outputs[name] = raw.OutputChanges[name]
		}
	}
	for _, r := range raw.ResourceDrift {
		if drifted(r.Change) {
			p.Drift = append(p.Drift, clean(r.Address))
		}
	}
	var err error
	if p.exact, err = json.Marshal(exact); err != nil {
		return Plan{}, errPlan
	}
	return p, nil
}

// drifted leaves out what only a provider rewrote. After creating a resource
// it often turns a missing list of tags into an empty one, and nobody should
// have to look for the person behind that.
func drifted(v values) bool {
	before, wasThere := v.Before.(map[string]any)
	after, isThere := v.After.(map[string]any)
	if !wasThere || !isThere {
		return true
	}
	// An empty text counts as missing for an attribute only. As the value of a
	// tag it is a real difference.
	attributes := func(m map[string]any) map[string]any {
		out := map[string]any{}
		for k, item := range m {
			if item = filled(item); item != nil && item != "" {
				out[k] = item
			}
		}
		return out
	}
	return !reflect.DeepEqual(attributes(before), attributes(after))
}

// filled drops missing and empty entries of nested objects.
func filled(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, item := range v {
			if item = filled(item); item != nil {
				out[k] = item
			}
		}
		if len(out) > 0 {
			return out
		}
		return nil
	case []any:
		if len(v) == 0 {
			return nil
		}
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = filled(item)
		}
		return out
	}
	return value
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// Digest identifies the exact changes, including values that are masked in
// the summary. The key keeps a short secret from being guessed from it.
func (p Plan) Digest(key []byte) string {
	h := hmac.New(sha256.New, key)
	h.Write(p.exact)
	return hex.EncodeToString(h.Sum(nil))
}

func (p Plan) Empty() bool { return len(p.Changes) == 0 && len(p.Outputs) == 0 }

// Count returns the number of resources with an action.
func (p Plan) Count(a Action) int {
	n := 0
	for _, c := range p.Changes {
		if c.Action == a {
			n++
		}
	}
	return n
}

// Destroys counts resources that stop existing, if only for a moment.
func (p Plan) Destroys() int { return p.Count(Delete) + p.Count(Replace) }

// Names returns the changed resources for history. Instance keys can hold any
// text and stay out.
func (p Plan) Names() []policy.Resource {
	var names []policy.Resource
	for _, c := range p.Changes {
		r := policy.Resource{Kind: string(c.Action), Name: withoutKeys(c.Address)}
		if r.Valid() && !slices.Contains(names, r) {
			names = append(names, r)
		}
	}
	return names
}

func withoutKeys(address string) string {
	var out strings.Builder
	quoted, depth := false, 0
	for i := 0; i < len(address); i++ {
		switch c := address[i]; {
		case quoted && c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '[':
			depth++
		case c == ']':
			depth--
		case c == ' ' && depth == 0:
			return out.String()
		case depth == 0:
			out.WriteByte(c)
		}
	}
	return out.String()
}

func change(address string, v values, origin any) (Change, error) {
	c := Change{Address: clean(address)}
	switch strings.Join(v.Actions, " ") {
	case "no-op":
		c.Action = Keep
		return c, nil
	case "create":
		c.Action = Create
	case "update":
		c.Action = Update
	case "delete create", "create delete":
		c.Action = Replace
	case "delete":
		c.Action = Delete
	case "read":
		c.Action = Read
	case "forget":
		c.Action = Forget
	default:
		return c, errPlan
	}
	if c.Action == Delete || c.Action == Forget {
		return c, nil // the address says it all
	}
	before, err := masked(v.Before, v.BeforeSensitive)
	if err != nil {
		return c, err
	}
	after, err := masked(v.After, v.AfterSensitive)
	if err != nil {
		return c, err
	}
	d := differ{replaces: map[string]bool{}, origin: origin}
	for _, path := range v.ReplacePaths {
		name := ""
		for _, step := range path {
			name = join(name, step)
		}
		d.replaces[name] = true
	}
	d.compare("", side{v.Before, before}, side{v.After, after}, v.AfterUnknown)
	c.Fields = d.fields
	return c, nil
}

// masked hides what OpenTofu marks as sensitive, and then what Permit
// recognizes. OpenTofu loses its marks when a value passes through a provider.
func masked(value, sensitive any) (any, error) {
	data, err := json.Marshal(hide(value, sensitive))
	if err != nil {
		return nil, err
	}
	if data, _, err = mask.Response(data, nil); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var out any
	return out, dec.Decode(&out)
}

func hide(value, sensitive any) any {
	if sensitive == true {
		if value == nil {
			return nil
		}
		return mask.Text
	}
	switch v := value.(type) {
	case map[string]any:
		marks, _ := sensitive.(map[string]any)
		out := make(map[string]any, len(v))
		for k, item := range v {
			out[k] = hide(item, marks[k])
		}
		return out
	case []any:
		marks, _ := sensitive.([]any)
		out := make([]any, len(v))
		for i, item := range v {
			var mark any
			if i < len(marks) {
				mark = marks[i]
			}
			out[i] = hide(item, mark)
		}
		return out
	}
	return value
}

// side is one value and what may be shown of it.
type side struct{ raw, shown any }

type differ struct {
	origin   any
	replaces map[string]bool
	fields   []Field
}

func (d *differ) compare(path string, before, after side, unknown any) {
	if unknown == true {
		d.add(path, before, side{}, true)
		return
	}
	marks, _ := unknown.(map[string]any)
	if b, a, ok := pair[map[string]any](before, after); ok {
		keys := map[string]bool{}
		for _, m := range []map[string]any{b.raw, a.raw, marks} {
			for k := range m {
				keys[k] = true
			}
		}
		for _, k := range sortedKeys(keys) {
			d.compare(join(path, k), side{b.raw[k], b.shown[k]}, side{a.raw[k], a.shown[k]}, marks[k])
		}
		return
	}
	list, _ := unknown.([]any)
	if b, a, ok := pair[[]any](before, after); ok {
		for i := range max(len(b.raw), len(a.raw), len(list)) {
			d.compare(join(path, json.Number(strconv.Itoa(i))), side{at(b.raw, i), at(b.shown, i)}, side{at(a.raw, i), at(a.shown, i)}, at(list, i))
		}
		return
	}
	if reflect.DeepEqual(before.raw, after.raw) {
		return
	}
	// A policy is JSON in one string. Its statements deserve their own lines.
	if b, a := document(before), document(after); (b.raw != nil || a.raw != nil) && (b.raw != nil) == (before.raw != nil) && (a.raw != nil) == (after.raw != nil) {
		n := len(d.fields)
		if d.compare(path, b, a, nil); len(d.fields) > n {
			return
		}
	}
	d.add(path, before, after, false)
}

// document opens a string that holds a JSON object or list.
func document(s side) side {
	open := func(value any) any {
		text, _ := value.(string)
		if text = strings.TrimSpace(text); text == "" || text[0] != '{' && text[0] != '[' {
			return nil
		}
		dec := json.NewDecoder(strings.NewReader(text))
		dec.UseNumber()
		var out any
		if dec.Decode(&out) != nil || dec.Decode(new(any)) != io.EOF {
			return nil
		}
		return out
	}
	d := side{open(s.raw), open(s.shown)}
	if d.raw == nil || d.shown == nil {
		return side{}
	}
	return d
}

type typed[T any] struct{ raw, shown T }

// pair opens two containers of the same kind. A missing one counts as empty. A
// container that is masked as a whole stays closed.
func pair[T any](before, after side) (b, a typed[T], ok bool) {
	open := func(s side, t *typed[T]) (filled, valid bool) {
		if s.raw == nil {
			return false, true
		}
		var rawOK, shownOK bool
		t.raw, rawOK = s.raw.(T)
		t.shown, shownOK = s.shown.(T)
		return true, rawOK && shownOK
	}
	filledB, validB := open(before, &b)
	filledA, validA := open(after, &a)
	return b, a, validB && validA && (filledA || filledB)
}

func at(list []any, i int) any {
	if i < len(list) {
		return list[i]
	}
	return nil
}

func join(path string, step any) string {
	switch s := step.(type) {
	case json.Number:
		return path + "[" + s.String() + "]"
	case string:
		if path == "" {
			return s
		}
		return path + "." + s
	}
	return path + "[?]"
}

func (d *differ) add(path string, before, after side, unknown bool) {
	f := Field{Path: clean(path), Before: show(before.shown), After: show(after.shown), Unknown: unknown}
	if unknown {
		f.After = Unknown
	}
	f.Own = !unknown && own(d.origin, path)
	f.Masked = strings.Contains(f.Before+f.After, mask.Text)
	for replaced := range d.replaces {
		f.Replaces = f.Replaces || path == replaced || strings.HasPrefix(path, replaced+".") || strings.HasPrefix(path, replaced+"[") || strings.HasPrefix(replaced, path+".") || strings.HasPrefix(replaced, path+"[")
	}
	d.fields = append(d.fields, f)
}

func show(value any) string {
	if value == nil {
		return ""
	}
	if text, ok := value.(string); ok && text == mask.Text {
		return text
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if enc.Encode(value) != nil {
		return "?"
	}
	return clean(strings.TrimSpace(out.String()))
}

// clean keeps control codes away from the reviewer's terminal. They could
// hide or rewrite a line of the summary.
func clean(text string) string {
	if !strings.ContainsFunc(text, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return text
	}
	quoted := strconv.Quote(text)
	return strings.ReplaceAll(quoted[1:len(quoted)-1], `\"`, `"`)
}

// Summary counts the changes in one line.
func (p Plan) Summary() string {
	if p.Empty() {
		return "No changes"
	}
	var parts []string
	for _, a := range []Action{Create, Update, Replace, Delete, Forget, Read, Keep} {
		if n := p.Count(a); n > 0 {
			words := map[Action]string{Forget: "removed from the state", Read: "read during the apply", Keep: "moved or imported"}
			if text, ok := words[a]; ok {
				parts = append(parts, fmt.Sprintf("%d %s", n, text))
			} else {
				parts = append(parts, fmt.Sprintf("%d to %s", n, a))
			}
		}
	}
	if len(parts) == 0 {
		return "Only outputs change"
	}
	return strings.Join(parts, " · ")
}

const maxShown = 2000

// Text is the summary that people and agents read.
func (p Plan) Text() string {
	var out strings.Builder
	for _, line := range p.Providers {
		out.WriteString("provider " + line + "\n")
	}
	signs := map[Action]string{Create: "+", Update: "~", Replace: "±", Delete: "-", Read: "<", Forget: "x", Keep: "="}
	section := func(changes []Change, label string) {
		for _, c := range changes {
			fmt.Fprintf(&out, "%s %s%s · %s", signs[c.Action], label, c.Address, c.Action)
			if c.Moved != "" {
				fmt.Fprintf(&out, " · moved from %s", c.Moved)
			}
			if c.Imported {
				out.WriteString(" · imported")
			}
			out.WriteString("\n")
			for _, f := range c.Fields {
				if c.Action == Create && f.After == "" {
					continue
				}
				value := short(f.After)
				if c.Action != Create && c.Action != Read {
					value = none(short(f.Before)) + " → " + none(value)
				}
				if f.Path != "" {
					value = f.Path + " · " + value
				}
				if f.Masked && f.Before == f.After {
					value += " · changed"
				}
				if f.Replaces && c.Action == Replace {
					value += " · forces the replacement"
				}
				out.WriteString("    " + value + "\n")
			}
		}
	}
	section(p.Changes, "")
	section(p.Outputs, "output ")
	if len(p.Drift) > 0 {
		out.WriteString("\nChanged outside OpenTofu since its last run · " + strings.Join(p.Drift, ", ") + "\n")
	}
	return out.String()
}

func none(text string) string {
	if text == "" {
		return "none"
	}
	return text
}

func short(text string) string {
	if runes := []rune(text); len(runes) > maxShown {
		return string(runes[:maxShown]) + fmt.Sprintf("… (%d more characters)", len(runes)-maxShown)
	}
	return text
}
