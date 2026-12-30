package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/aws/mask"
	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/cli/proxy"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
)

// Direct serves aws in an ordinary shell, outside any session.
func Direct(args []string) error {
	home, cwd, err := session.LocalPaths()
	if err != nil {
		return err
	}
	tty, ttyErr := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if ttyErr == nil {
		defer tty.Close()
	}
	if caller := session.Caller(ttyErr == nil); caller != session.Person {
		err := directAgent(home, cwd, caller, args, os.Stdout)
		if err != nil && caller == session.Script {
			fmt.Fprintln(os.Stderr, "Permit found no terminal, so the rules for agents apply. An unattended script can call the AWS CLI by its full path")
		}
		return err
	}
	c, runs := commands.Locate(args)
	if slices.ContainsFunc(args, func(arg string) bool { return strings.HasPrefix(arg, "--cli-auto") }) {
		return policy.UsageError("Permit cannot check a command that is chosen in the AWS CLI's prompt mode")
	}
	if !runs {
		return broker.Plain(args)
	}
	return broker.RunDirect(home, cwd, c, args, func() error { return confirmChange(tty, c, args) })
}

func directAgent(home, cwd, caller string, args []string, w io.Writer) error {
	if proxy.AWSHelpRequest(args) {
		rules := settings.LoadAccess(home, cwd).Rules("session")
		return proxy.Help(&rules, args, w)
	}
	cmd, format, err := proxy.ParseOutput(args)
	if err != nil {
		return err
	}
	data, err := broker.Answer(context.Background(), home, cwd, caller, append([]string{"aws"}, cmd...))
	if err != nil {
		return err
	}
	return format.Print(data, w, os.Stderr)
}

var (
	errNotConfirmed = policy.Denied("You did not confirm the change. Nothing was sent to AWS")
	secretOption    = regexp.MustCompile(`(?i)(password|secret|token|credential|private-key|auth)`)
)

// confirmChange shows the exact command. A person needs its target to decide,
// so it appears on their terminal and nowhere else.
func confirmChange(tty io.ReadWriter, c commands.Command, args []string) error {
	name := c.Name
	if c.Class == commands.Unknown {
		name = "This command"
	} else {
		name = "aws " + name
	}
	fmt.Fprintf(tty, "Permit · %s %s\n\n  %s\n  %s\n\n", name, c.Class.Meaning(), shown(args), login(args))
	answer := "y"
	switch c.Class {
	case commands.Access, commands.Delete:
		words := strings.Fields(c.Name)
		answer = words[len(words)-1]
		fmt.Fprintf(tty, "Type %s to continue: ", answer)
	case commands.Configuration:
		fmt.Fprint(tty, "If OpenTofu manages this resource, change it there. Its next run would undo this.\nRun it? [y/N] ")
	default:
		fmt.Fprint(tty, "Run it? [y/N] ")
	}
	if answered(tty, answer) {
		return nil
	}
	return errNotConfirmed
}

// answered reads one line. A plain y also accepts yes.
func answered(tty io.Reader, answer string) bool {
	line, err := bufio.NewReader(io.LimitReader(tty, 256)).ReadString('\n')
	line = strings.TrimSpace(line)
	return err == nil && (line == answer || answer == "y" && (strings.EqualFold(line, "y") || strings.EqualFold(line, "yes")))
}

// shown prints a command line without recognized secrets or control codes.
func shown(args []string) string {
	out := "aws"
	hide := false
	for _, arg := range args {
		if strings.HasPrefix(arg, "--") {
			name, _, inline := strings.Cut(arg, "=")
			hide = secretOption.MatchString(name)
			if hide && inline {
				arg = name + "=" + mask.Text
			}
		} else if hide {
			arg = mask.Text
		}
		if arg = mask.String(arg); arg == "" || strings.ContainsFunc(arg, func(r rune) bool { return !unicode.IsPrint(r) }) {
			arg = strconv.Quote(arg)
		}
		out += " " + arg
	}
	if runes := []rune(out); len(runes) > 1500 {
		return string(runes[:1500]) + fmt.Sprintf(" … and %d more characters", len(runes)-1500)
	}
	return out
}

// login names the profile and region as far as the command line and the
// environment tell.
func login(args []string) string {
	find := func(option, fallback string, env ...string) string {
		value := ""
		for _, name := range env {
			if value == "" {
				value = os.Getenv(name)
			}
		}
		for i, arg := range args {
			if v, ok := strings.CutPrefix(arg, option+"="); ok {
				value = v
			} else if arg == option && i+1 < len(args) {
				value = args[i+1]
			}
		}
		if value == "" {
			return fallback
		}
		return strconv.Quote(value)
	}
	profile := find("--profile", "default", "AWS_PROFILE")
	if os.Getenv("AWS_ACCESS_KEY_ID") != "" && profile == "default" {
		profile = "keys from the environment"
	}
	return "profile " + profile + " · region " + find("--region", "from your AWS settings", "AWS_REGION", "AWS_DEFAULT_REGION")
}
