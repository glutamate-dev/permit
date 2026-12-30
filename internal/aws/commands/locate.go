package commands

import (
	"slices"
	"strings"
)

// Options of the CLI itself. They may stand before or between the words of a
// command, and the CLI accepts any clear beginning of a name.
var (
	globalFlags = []string{"debug", "no-verify-ssl", "no-paginate", "no-sign-request", "no-cli-pager", "cli-auto-prompt", "no-cli-auto-prompt"}
	globalPairs = []string{"endpoint-url", "output", "query", "profile", "region", "color", "ca-bundle", "cli-read-timeout",
		"cli-connect-timeout", "cli-binary-format", "cli-error-format"}
)

// Locate finds the command in an unrestricted command line. The second result
// is false if the line runs nothing, such as a request for help or a version.
// Anything unclear is an Unknown command, which counts as a change.
func Locate(args []string) (Command, bool) {
	var words []string
	for i := 0; i < len(args) && len(words) < 5; i++ {
		text, option := strings.CutPrefix(args[i], "--")
		if !option {
			words = append(words, args[i])
			continue
		}
		name, _, inline := strings.Cut(text, "=")
		begins := func(full string) bool { return name != "" && strings.HasPrefix(full, name) }
		switch {
		case name == "version" && len(words) == 0:
			return Command{}, false
		case slices.ContainsFunc(globalPairs, begins):
			if !inline {
				i++
			}
			continue
		case slices.ContainsFunc(globalFlags, begins):
			continue
		}
		break // an option of the command itself
	}
	return locate(words, args)
}

func locate(words, args []string) (Command, bool) {
	if len(words) == 0 {
		return Command{Class: Unknown, Label: '-'}, len(args) > 0 && !onlyHelp(args)
	}
	c, n := Lookup(words)
	last := args[len(args)-1] == "help"
	for i := 0; i <= n && i < len(words); i++ {
		if last && words[i] == "help" && i == len(words)-1 {
			return c, false
		}
	}
	if _, group := sections()[words[0]]; group && len(words) == 1 && c.Class == Unknown {
		return c, false // the CLI answers a bare service name with its usage
	}
	return c, true
}

func onlyHelp(args []string) bool {
	return len(args) == 1 && (args[0] == "help" || args[0] == "--help" || args[0] == "-h")
}
