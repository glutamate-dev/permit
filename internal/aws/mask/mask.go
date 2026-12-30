// Package mask removes secrets from AWS responses. It combines the fields that
// AWS marks as sensitive with names and formats that usually carry secrets.
// It lowers the chance of a leak. A secret in an ordinary field with an
// ordinary format can still get through.
package mask

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Text replaces every hidden value.
const Text = "[masked by Permit]"

const maxDepth = 64

var errResponse = errors.New("invalid AWS response")

type node struct {
	next map[string]*node
	hide bool
}

// Response masks one JSON response. Paths use the catalog's notation, such as
// "taskDefinition.containerDefinitions[].environment". The second result lists
// where something was hidden, by field name only.
func Response(data []byte, paths []string) ([]byte, []string, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber() // identifiers can exceed the precision of a float
	var value any
	if dec.Decode(&value) != nil || dec.Decode(new(any)) != io.EOF {
		return nil, nil, errResponse
	}
	root := &node{}
	for _, path := range paths {
		root.add(path)
	}
	m := masker{found: map[string]bool{}}
	value = m.value(value, root, "", 0)
	if m.deep {
		return nil, nil, errResponse
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, nil, errResponse
	}
	return bytes.TrimSpace(out.Bytes()), slices.Sorted(maps.Keys(m.found)), nil
}

func (n *node) add(path string) {
	for _, step := range steps(path) {
		if n.next == nil {
			n.next = map[string]*node{}
		}
		if n.next[step] == nil {
			n.next[step] = &node{}
		}
		n = n.next[step]
	}
	n.hide = true
}

// steps splits "a.b[]{}" into a, b, [] and {}.
func steps(path string) []string {
	path = strings.ReplaceAll(strings.ReplaceAll(path, "[]", ".[]"), "{}", ".{}")
	return strings.Split(strings.TrimPrefix(path, "."), ".")
}

func (n *node) step(name string) *node {
	if n == nil {
		return nil
	}
	return n.next[name]
}

type masker struct {
	found map[string]bool
	deep  bool
}

var (
	// The end of a field name that usually holds a secret itself.
	secretField = regexp.MustCompile(`(?i)(password|passwd|passphrase|passcode|secret|secret[_-]?string|secret[_-]?binary|secret[_-]?key|secret[_-]?access[_-]?key|private[_-]?key|shared[_-]?key|auth[_-]?key|api[_-]?key|encryption[_-]?key|signing[_-]?key|(access|auth|refresh|session|bearer|id|security|api|bot|oauth|user|login)[_-]?token|credentials?|connection[_-]?string|authorization|cookie)$`)
	// Environment variables and settings use looser names.
	secretName = regexp.MustCompile(`(?i)(pass|pwd|secret|token|credential|private|api_?key|auth|dsn|_key$|^key$|salt|signature|webhook|database_?url|connection|_uri$)`)
	// Containers whose values are configuration that people write by hand.
	settings = regexp.MustCompile(`(?i)^(environment|environment_?variables|runtimeEnvironmentVariables|containerEnvironment|variables|env|env_?vars|stageVariables)$`)
	// Scripts and rendered settings are free text that often embeds secrets.
	scripts = regexp.MustCompile(`(?i)^(user_?data|customer_?router_?config|customerGatewayConfiguration|master_?user_?password)$`)
)

func (m *masker) hide(path string, value any) any {
	switch value.(type) {
	case nil, bool:
		return value
	}
	if value == "" {
		return value
	}
	m.found[path] = true
	return Text
}

// all hides every value below a sensitive field but keeps the names, so that
// a reader can see which variables exist.
func (m *masker) all(value any, path string) any {
	switch v := value.(type) {
	case []any:
		for i := range v {
			v[i] = m.all(v[i], path)
		}
		return v
	case map[string]any:
		name, content := pair(v)
		for key := range v {
			if content == "" || key != name {
				v[key] = m.all(v[key], path)
			}
		}
		return v
	}
	return m.hide(path, value)
}

// pair recognizes one entry of a list such as {"name": ..., "value": ...}.
func pair(v map[string]any) (name, content string) {
	for _, p := range [][2]string{{"name", "value"}, {"Name", "Value"}, {"key", "value"}, {"Key", "Value"},
		{"ParameterKey", "ParameterValue"}, {"OutputKey", "OutputValue"}, {"OptionName", "Value"}, {"ParameterName", "ParameterValue"}} {
		if _, ok := v[p[0]].(string); !ok {
			continue
		}
		if _, ok := v[p[1]]; ok {
			return p[0], p[1]
		}
	}
	return "", ""
}

func (m *masker) value(value any, n *node, path string, depth int) any {
	if depth > maxDepth {
		m.deep = true
		return nil
	}
	if n != nil && n.hide {
		return m.all(value, path)
	}
	switch v := value.(type) {
	case []any:
		for i := range v {
			v[i] = m.value(v[i], n.step("[]"), path+"[]", depth+1)
		}
		return v
	case map[string]any:
		name, content := pair(v)
		for key, item := range v {
			next, at := n.step(key), strings.TrimPrefix(path+"."+key, ".")
			if next == nil {
				if next = n.step("{}"); next != nil {
					at = path + "{}"
				}
			}
			_, text := item.(string)
			switch {
			case settings.MatchString(key) && variables(item), scripts.MatchString(key):
				v[key] = m.all(item, at)
			case text && secretField.MatchString(key) && !reference(item.(string)):
				v[key] = m.hide(at, item)
			case key == content && text && secretName.MatchString(v[name].(string)) && !reference(item.(string)):
				v[key] = m.hide(at, item)
			default:
				v[key] = m.value(item, next, at, depth+1)
			}
		}
		return v
	case string:
		return m.text(v, path, depth)
	}
	return value
}

// variables tells a map or list of settings from an ordinary object that
// happens to be called "environment".
func variables(value any) bool {
	switch v := value.(type) {
	case []any:
		return len(v) > 0 && slices.IndexFunc(v, func(item any) bool {
			entry, ok := item.(map[string]any)
			if !ok {
				_, text := item.(string)
				return !text
			}
			name, _ := pair(entry)
			return name == ""
		}) < 0
	case map[string]any:
		for _, item := range v {
			if _, ok := item.(string); !ok {
				return false
			}
		}
		_, structured := v["type"]
		return !structured
	}
	return false
}

// reference accepts pointers to a secret, which are useful and harmless.
func reference(text string) bool {
	return strings.HasPrefix(text, "arn:aws") && !strings.ContainsAny(text, " \n") || strings.HasPrefix(text, "{{resolve:")
}

var formats = []*regexp.Regexp{
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)`),
	regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[abeoprs]-[A-Za-z0-9-]{10,}|(sk|rk|pk)_(live|test)_[A-Za-z0-9]{10,}|sk-[A-Za-z0-9_-]{20,}|AIza[A-Za-z0-9_-]{30,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{30,}|hf_[A-Za-z0-9]{20,}|dop_v1_[a-f0-9]{40,})`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`),
	regexp.MustCompile(`https://hooks\.slack\.com/[A-Za-z]+/[A-Za-z0-9/_-]+`),
	regexp.MustCompile(`https://(discord|discordapp)\.com/api/webhooks/[A-Za-z0-9/_-]+`),
}

// These keep the text around the secret.
var parts = []*regexp.Regexp{
	regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@"']*:)([^\s@"']+)(@)`),
	regexp.MustCompile(`(X-Amz-(?:Signature|Security-Token|Credential)=)([^&\s"']+)()`),
	regexp.MustCompile(`(?i)arn:aws[^\s"',]+|(\\?["']?[a-z0-9_.-]*(?:password|passwd|pwd|secret|token|api_?key|access_?key|private_?key|credentials?)\\?["']?\s*[=:]\s*\\?["']?)([^\s"'\\,;&}]{4,})()`),
	regexp.MustCompile(`(?i)(\bauthorization\\?["']?\s*[:=]\s*\\?["']?(?:basic|bearer)\s+)([^\s"'\\]+)()`),
	regexp.MustCompile(`(?i)(\bbearer\s+)([a-z0-9._~+/=-]{12,})()`),
	regexp.MustCompile(`(?i)(--?(?:password|token|secret|api-key)[ =])([^\s"']+)()`),
}

// String masks one text outside a response.
func String(text string) string {
	m := masker{found: map[string]bool{}}
	return m.text(text, "", 0)
}

func (m *masker) text(text, path string, depth int) string {
	// A policy or an event is often JSON inside a string.
	if trimmed := strings.TrimSpace(text); len(trimmed) > 1 && (trimmed[0] == '{' || trimmed[0] == '[') {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		var inner any
		if dec.Decode(&inner) == nil && dec.Decode(new(any)) == io.EOF {
			before := len(m.found)
			masked := m.value(inner, nil, path, depth+1)
			if len(m.found) == before && !m.touched(path) {
				return text
			}
			var out bytes.Buffer
			enc := json.NewEncoder(&out)
			enc.SetEscapeHTML(false)
			if enc.Encode(masked) != nil {
				m.found[path] = true
				return Text
			}
			return strings.TrimSpace(out.String())
		}
	}
	clean := text
	for _, format := range formats {
		clean = format.ReplaceAllString(clean, Text)
	}
	for _, part := range parts {
		clean = part.ReplaceAllStringFunc(clean, func(match string) string {
			p := part.FindStringSubmatch(match)
			if p[2] == "" || reference(p[2]) || strings.HasPrefix(p[2], "[masked") || strings.HasPrefix(p[2], "$") {
				return match
			}
			return p[1] + Text + p[3]
		})
	}
	if clean != text {
		m.found[path] = true
	}
	return clean
}

// touched reports whether an earlier entry already recorded this field or one
// inside it. The set alone would then hide a second change.
func (m *masker) touched(path string) bool {
	for found := range m.found {
		if strings.HasPrefix(found, path) {
			return true
		}
	}
	return false
}
