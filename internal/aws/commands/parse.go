package commands

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/policy"
)

const maxArguments = 64 << 10

// Call is a command rebuilt from names in the catalog.
type Call struct {
	Command
	args []string
	set  []string // names of the options in args
}

// Options with which a caller pages by hand. The CLI refuses to combine them
// with its own paging.
var manualPaging = regexp.MustCompile(`^(exclusive-start-|start-record-|max|limit$|position$|number-of-lines$|resources-per-page$)|(marker|token)$`)

// Set lists the options in the order given.
func (c Call) Set() []string { return c.set }

// Values returns what the caller passed for one option.
func (c Call) Values(name string) []string {
	for i, arg := range c.args {
		if value, ok := strings.CutPrefix(arg, "--"+name+"="); ok {
			return []string{value}
		}
		if arg == "--"+name {
			// Parse never lets a value of a list start with a dash.
			end := i + 1
			for end < len(c.args) && !strings.HasPrefix(c.args[end], "-") {
				end++
			}
			return c.args[i+1 : end]
		}
	}
	return nil
}

// Bound limits a read that the CLI would otherwise follow to its last page.
func (c *Call) Bound(items int) {
	for _, name := range c.set {
		if name == "max-items" || name != "starting-token" && manualPaging.MatchString(name) {
			return
		}
	}
	if slices.ContainsFunc(c.Options, func(o Option) bool { return o.Name == "max-items" }) {
		c.args = append(c.args, fmt.Sprintf("--max-items=%d", items))
	}
}

// Args returns the complete command line after "aws". Global options such as
// the profile and region are the host's to add.
func (c Call) Args() []string {
	return append(strings.Fields(c.Name), c.args...)
}

// These options decide which login, place or server a request uses, or how the
// host's CLI behaves. Only the host may set them.
var hostOptions = []string{
	"profile", "endpoint-url", "no-verify-ssl", "no-sign-request", "ca-bundle", "debug", "cli-read-timeout",
	"cli-connect-timeout", "cli-binary-format", "cli-auto-prompt", "no-cli-auto-prompt", "cli-error-format", "version",
}

// Parse checks a read against the catalog and rebuilds it. The real CLI also
// accepts shortened option names and loads local files named in a value.
// Permit accepts neither, because the host would act on them outside the
// sandbox. Region is the only one that a request may repeat.
func Parse(args []string, region string) (Call, error) {
	size := 0
	for _, arg := range args {
		if size += len(arg) + 1; size > maxArguments {
			return Call{}, policy.UsageError("The command is too long")
		}
		if err := checkText(arg); err != nil {
			return Call{}, err
		}
	}
	// Global options may come before the service.
	var err error
	for len(args) > 0 && strings.HasPrefix(args[0], "--") {
		if args, err = global(args, region); err != nil {
			return Call{}, err
		}
	}
	command, n := Lookup(args)
	if len(args) == 0 {
		return Call{}, policy.UsageError("Expected an AWS service and operation")
	}
	call := Call{Command: command}
	if command.Class != Read {
		return call, nil
	}
	args = args[n:]
	var seen []string
	for len(args) > 0 {
		word := args[0]
		if !strings.HasPrefix(word, "--") {
			if args, err = call.positional(args, &seen); err != nil {
				return Call{}, err
			}
			continue
		}
		name, value, inline := strings.Cut(word[2:], "=")
		i := slices.IndexFunc(command.Options, func(o Option) bool { return o.Name == name && !o.positional })
		if i < 0 {
			if args, err = global(args, region); err != nil {
				return Call{}, err
			}
			continue
		}
		if slices.Contains(seen, name) {
			return Call{}, policy.UsageError(fmt.Sprintf("--%s appears twice", name))
		}
		seen = append(seen, name)
		args = args[1:]
		end := 0
		for end < len(args) && !strings.HasPrefix(args[end], "-") {
			end++
		}
		switch o := command.Options[i]; {
		case o.kind == flag:
			if inline {
				return Call{}, policy.UsageError(fmt.Sprintf("--%s takes no value", name))
			}
			call.args = append(call.args, "--"+name)
			continue
		case inline:
			call.args = append(call.args, "--"+name+"="+value)
			continue
		case o.kind == list:
			if end == 0 {
				return Call{}, policy.UsageError(fmt.Sprintf("--%s needs at least one value", name))
			}
			call.args = append(append(call.args, "--"+name), args[:end]...)
			args = args[end:]
		case end > 0:
			// Joined, a value can never be read as another option.
			call.args = append(call.args, "--"+name+"="+args[0])
			args = args[1:]
		case o.kind == optional:
			call.args = append(call.args, "--"+name)
		default:
			return Call{}, policy.UsageError(fmt.Sprintf("--%s needs a value", name))
		}
	}
	call.set = seen
	for _, o := range command.Options {
		if o.Required && !slices.Contains(seen, o.Name) {
			return Call{}, policy.UsageError(fmt.Sprintf("aws %s needs --%s", command.Name, o.Name))
		}
	}
	return call, nil
}

func (c *Call) positional(args []string, seen *[]string) ([]string, error) {
	for _, o := range c.Options {
		if o.positional && !slices.Contains(*seen, o.Name) && !strings.HasPrefix(args[0], "-") {
			*seen = append(*seen, o.Name)
			c.args = append(c.args, args[0])
			return args[1:], nil
		}
	}
	return nil, policy.UsageError("Unexpected value " + quote(args[0]))
}

// global consumes an option that belongs to the CLI rather than the command.
// Any other output format is up to the client, which asks for JSON here.
func global(args []string, region string) ([]string, error) {
	name, value, inline := strings.Cut(strings.TrimPrefix(args[0], "--"), "=")
	switch {
	case (name == "no-cli-pager" || name == "no-paginate") && !inline:
		// Permit limits the number of items either way.
		return args[1:], nil
	case name == "region":
		rest := args[1:]
		if !inline && len(rest) > 0 {
			value, rest = rest[0], rest[1:]
		}
		if value != region || region == "" {
			return nil, policy.ScopeError("Permit uses the approved region " + region + ". Only the operator can change it")
		}
		return rest, nil
	case name == "output":
		rest := args[1:]
		if !inline && len(rest) > 0 {
			value, rest = rest[0], rest[1:]
		}
		if value != "json" {
			return nil, policy.UsageError("Use JSON output for this read")
		}
		return rest, nil
	case slices.Contains(hostOptions, name):
		return nil, policy.ScopeError("--" + name + " is set by the operator")
	case strings.HasPrefix(name, "cli-input-") || name == "generate-cli-skeleton":
		return nil, policy.UsageError("Pass options directly. --" + name + " is not supported")
	}
	return nil, policy.UsageError("Unknown option " + quote(args[0]) + ". Use the full name from the AWS documentation")
}

func checkText(arg string) error {
	for _, c := range arg {
		if c < ' ' && c != '\n' && c != '\t' || c == 0x7f || c == '\uFFFD' {
			return policy.UsageError("The command contains control characters")
		}
	}
	// The shorthand syntax can also load a file in the middle of a value.
	_, value, _ := strings.Cut(arg, "=")
	for _, text := range []string{arg, value} {
		if strings.HasPrefix(text, "file://") || strings.HasPrefix(text, "fileb://") {
			return policy.UsageError("Permit does not load files for a request. Pass the value itself")
		}
	}
	if strings.Contains(arg, "@=") {
		return policy.UsageError("Permit does not accept @= because the AWS CLI would load a file. Pass the value itself")
	}
	return nil
}

func quote(text string) string {
	if len(text) > 40 {
		text = text[:40] + "..."
	}
	return fmt.Sprintf("%q", text)
}
