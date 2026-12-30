package tofu

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/aws/mask"
)

// Errors are what OpenTofu reported with its -json option. Its ordinary text
// would not do, since a configuration can print lines that look like it.
type Errors []diagnostic

type diagnostic struct {
	Severity string
	Summary  string
	Detail   string
	Address  string
	Range    struct {
		Filename string
		Start    struct{ Line int }
	}
}

// Diagnostics finds the errors in a stream of JSON lines.
func Diagnostics(output []byte) Errors {
	var found Errors
	for _, line := range bytes.Split(output, []byte("\n")) {
		var event struct{ Diagnostic *diagnostic }
		if json.Unmarshal(line, &event) == nil && event.Diagnostic != nil && event.Diagnostic.Severity == "error" && len(found) < 20 {
			found = append(found, *event.Diagnostic)
		}
	}
	return found
}

func (d diagnostic) place() string {
	if d.Range.Filename == "" {
		return ""
	}
	return clean(fmt.Sprintf("%s line %d", d.Range.Filename, d.Range.Start.Line))
}

// Text is for the person whose login ran OpenTofu.
func (e Errors) Text() string {
	var out []string
	for _, d := range e {
		lines := []string{d.Summary}
		if place := d.place(); place != "" {
			lines = append(lines, "  "+place)
		}
		if d.Address != "" {
			lines = append(lines, "  "+d.Address)
		}
		for _, line := range strings.Split(strings.TrimSpace(d.Detail), "\n") {
			lines = append(lines, "  "+line)
		}
		for i, line := range lines {
			lines[i] = strings.TrimRight(clean(mask.String(line)), " ")
		}
		out = append(out, strings.Join(slices.DeleteFunc(lines, func(line string) bool { return line == "" }), "\n"))
	}
	return strings.Join(out, "\n")
}

var errorCode = regexp.MustCompile(`api error ([A-Za-z]+):`)

// The text around a code can come from the configuration, so only names from
// this list leave.
var knownCodes = []string{"AccessDenied", "AccessDeniedException", "AuthFailure", "ExpiredToken", "ExpiredTokenException", "InvalidClientTokenId", "NoSuchBucket", "NoSuchEntity",
	"RequestLimitExceeded", "ResourceNotFoundException", "Throttling", "ThrottlingException", "UnauthorizedOperation", "UnrecognizedClientException", "ValidationError", "ValidationException"}

// ForAgent names where each error is and what AWS called it. The message can
// repeat any value, so it stays with the person.
func (e Errors) ForAgent() string {
	var out []string
	for _, d := range e {
		var parts []string
		if place := d.place(); place != "" {
			parts = append(parts, place)
		}
		if d.Address != "" {
			parts = append(parts, clean(withoutKeys(d.Address)))
		}
		for _, m := range errorCode.FindAllStringSubmatch(d.Summary+" "+d.Detail, -1) {
			if part := "AWS " + m[1]; slices.Contains(knownCodes, m[1]) && !slices.Contains(parts, part) {
				parts = append(parts, part)
			}
		}
		if len(parts) == 0 {
			parts = []string{"no place given"}
		}
		out = append(out, strings.Join(parts, " · "))
	}
	return strings.Join(out, "\n")
}

// Printable masks and cleans text of a program for the person's terminal.
func Printable(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	for i, line := range lines {
		lines[i] = clean(mask.String(line))
	}
	return strings.Join(lines, "\n")
}
