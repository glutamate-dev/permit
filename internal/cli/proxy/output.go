package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/jmespath/go-jmespath"

	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
)

// These are presentation options of the sandboxed client. Neither the query
// nor the selected format goes to the broker or the credentialed AWS CLI.
type Presentation struct {
	query *jmespath.JMESPath
	text  bool
}

var badQuery = policy.UsageError("Invalid JMESPath query for the selected metadata")

func ParseOutput(args []string) ([]string, Presentation, error) {
	var p Presentation
	var cmd []string
	var format string
	for i := 0; i < len(args); i++ {
		name, value, inline := strings.Cut(args[i], "=")
		if name != "--query" && name != "--output" {
			cmd = append(cmd, args[i])
			continue
		}
		if !inline {
			i++
			if i == len(args) {
				return nil, p, policy.UsageError("Missing value for " + name)
			}
			value = args[i]
		}
		if name == "--output" {
			if format != "" || value != "json" && value != "text" {
				return nil, p, policy.UsageError("Use --output json or text once")
			}
			format = value
			p.text = value == "text"
			continue
		}
		if p.query != nil || len(value) > 2048 || strings.HasPrefix(value, "--") {
			return nil, p, badQuery
		}
		q, err := jmespath.Compile(value)
		if err != nil {
			return nil, p, badQuery
		}
		p.query = q
	}
	return cmd, p, nil
}

func (p Presentation) Print(data []byte, w, warnings io.Writer) error {
	var value any
	if json.Unmarshal(data, &value) != nil {
		return ipc.ErrUnavailable
	}
	if obj, ok := value.(map[string]any); ok && (p.text || p.query != nil) {
		if obj["_permitTruncated"] == true {
			fmt.Fprintln(warnings, "Permit: partial result (_permitTruncated). Some resources may be missing.")
		}
		if fields, ok := obj["_permitOmitted"].([]any); ok {
			fmt.Fprintln(warnings, "Permit: values withheld by filtering (_permitOmitted):", strings.Trim(fmt.Sprint(fields), "[]"))
		}
		if fields, ok := obj["_permitMasked"].([]any); ok {
			noun := "fields"
			if len(fields) == 1 {
				noun = "field"
			}
			fmt.Fprintf(warnings, "Permit: secrets masked in %d %s (_permitMasked).\n", len(fields), noun)
		}
	}
	if p.query != nil {
		v, err := p.query.Search(value)
		if err != nil {
			return badQuery
		}
		value = v
	}
	if p.text {
		var out bounded.Output
		if err := writeText(&out, value, ""); err != nil {
			return err
		}
		_, err := io.Copy(w, &out.Buffer)
		return err
	}
	if p.query == nil {
		// Reformat the original, so that large identifiers keep every digit.
		var out bytes.Buffer
		if json.Indent(&out, data, "", "  ") != nil {
			return ipc.ErrUnavailable
		}
		out.WriteByte('\n')
		_, err := out.WriteTo(w)
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

// plain keeps large counts and sizes out of scientific notation.
func plain(v any) string {
	if n, ok := v.(float64); ok {
		return strconv.FormatFloat(n, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

// AWS-style text uses tab-separated scalars, with sorted object keys.
func writeText(out io.Writer, value any, label string) error {
	var row []string
	var nested []string
	scalar := func(v any) string {
		if v == nil {
			return "None"
		}
		if b, ok := v.(bool); ok {
			if b {
				return "True"
			}
			return "False"
		}
		return strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return ' '
			}
			return r
		}, plain(v))
	}
	switch v := value.(type) {
	case []any:
		for _, item := range v {
			switch item.(type) {
			case []any, map[string]any:
				if err := writeText(out, item, label); err != nil {
					return err
				}
			default:
				row = append(row, scalar(item))
			}
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			switch v[k].(type) {
			case []any, map[string]any:
				nested = append(nested, k)
			default:
				row = append(row, scalar(v[k]))
			}
		}
	default:
		row = append(row, scalar(v))
	}
	if len(row) > 0 {
		if label != "" {
			row = append([]string{strings.ToUpper(scalar(label))}, row...)
		}
		if _, err := fmt.Fprintln(out, strings.Join(row, "\t")); err != nil {
			return err
		}
	}
	for _, k := range nested {
		if err := writeText(out, value.(map[string]any)[k], k); err != nil {
			return err
		}
	}
	return nil
}
