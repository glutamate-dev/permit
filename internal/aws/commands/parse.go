package commands

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/policy"
)

const maxArguments = 64 << 10

var (
	profileName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.@-]{0,254}$`)
	regionName  = regexp.MustCompile(`^[a-z]+-[a-z]+(-[a-z]+)?-[0-9]{1,2}$`)
)

func ValidProfile(name string) bool { return profileName.MatchString(name) }
func ValidRegion(name string) bool  { return regionName.MatchString(name) }

// Call is a command rebuilt from names in the catalog.
type Call struct {
	Command
	Profile, Region string // as requested, or empty
	args            []string
	set             []string // names of the options in args
}

// Options with which a caller pages by hand. The CLI refuses to combine them
// with its own paging.
var manualPaging = regexp.MustCompile(`^(exclusive-start-|start-record-|max|limit$|position$|number-of-lines$|resources-per-page$)|(marker|token)$`)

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

// These options decide which server a request uses or how the CLI behaves.
var hostOptions = []string{
	"endpoint-url", "no-verify-ssl", "no-sign-request", "ca-bundle", "debug", "cli-read-timeout",
	"cli-connect-timeout", "cli-binary-format", "cli-auto-prompt", "no-cli-auto-prompt", "cli-error-format", "version",
}

// Parse checks a command against the catalog and rebuilds it. The real CLI also
// accepts shortened option names and loads local files named in a value.
// Permit accepts neither, because the command runs outside the sandbox. With an
// error, the result still names a known command.
func Parse(args []string) (Call, error) {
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
	var call Call
	var err error
	for len(args) > 0 && strings.HasPrefix(args[0], "--") {
		if args, err = call.global(args); err != nil {
			return Call{}, err
		}
	}
	if len(args) == 0 {
		return Call{}, policy.UsageError("Expected an AWS service and operation")
	}
	command, n := Lookup(args)
	call.Command = command
	if command.Class == Unknown {
		return Call{}, policy.UsageError("aws " + quote(command.Name) + " is not in Permit's list of AWS commands. Check the spelling with aws help")
	}
	args = args[n:]
	var seen []string
	for len(args) > 0 {
		word := args[0]
		if !strings.HasPrefix(word, "--") {
			if args, err = call.positional(args, &seen); err != nil {
				return call, err
			}
			continue
		}
		name, value, inline := strings.Cut(word[2:], "=")
		i := slices.IndexFunc(command.Options, func(o Option) bool { return o.Name == name && !o.positional })
		if i < 0 {
			if args, err = call.global(args); err != nil {
				return call, err
			}
			continue
		}
		if slices.Contains(seen, name) {
			return call, policy.UsageError(fmt.Sprintf("--%s appears twice", name))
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
				return call, policy.UsageError(fmt.Sprintf("--%s takes no value", name))
			}
			call.args = append(call.args, "--"+name)
			continue
		case inline:
			call.args = append(call.args, "--"+name+"="+value)
			continue
		case o.kind == list:
			if end == 0 {
				return call, policy.UsageError(fmt.Sprintf("--%s needs at least one value", name))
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
			return call, policy.UsageError(fmt.Sprintf("--%s needs a value", name))
		}
	}
	call.set = seen
	if slices.Contains(seen, "outfile") {
		return call, policy.Denied("aws " + command.Name + " writes its answer to a file on this Mac. Ask the person to run it")
	}
	for _, o := range command.Options {
		if o.Required && !slices.Contains(seen, o.Name) {
			return call, policy.UsageError(fmt.Sprintf("aws %s needs --%s", command.Name, o.Name))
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
func (c *Call) global(args []string) ([]string, error) {
	name, value, inline := strings.Cut(strings.TrimPrefix(args[0], "--"), "=")
	switch {
	case (name == "no-cli-pager" || name == "no-paginate") && !inline:
		// Permit limits the number of items either way.
		return args[1:], nil
	case name == "region" || name == "profile":
		rest := args[1:]
		if !inline && len(rest) > 0 {
			value, rest = rest[0], rest[1:]
		}
		into, valid := &c.Region, regionName
		if name == "profile" {
			into, valid = &c.Profile, profileName
		}
		if *into != "" || !valid.MatchString(value) {
			return nil, policy.UsageError("Use --" + name + " once, with a valid name")
		}
		*into = value
		return rest, nil
	case name == "output":
		rest := args[1:]
		if !inline && len(rest) > 0 {
			value, rest = rest[0], rest[1:]
		}
		if value != "json" {
			return nil, policy.UsageError("Use --output json here")
		}
		return rest, nil
	case slices.Contains(hostOptions, name):
		return nil, policy.UsageError("Permit does not accept --" + name)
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
			return policy.UsageError("Permit does not load files for a request. Pass the content itself, for example with \"$(cat FILE)\"")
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
