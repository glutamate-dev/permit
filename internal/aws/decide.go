package aws

import (
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/policy"
)

// Verdict says what happens to a command of an agent.
type Verdict int

const (
	Never Verdict = iota
	Ask           // a person has to approve this one command
	Run
)

const (
	// Identity answers with the account only, because the full answer can name
	// the person who signed in.
	Identity = "sts get-caller-identity"

	maxItems = 1000
)

// Command is one checked command. Only Check builds it. With an error from
// Check, it holds no more than the name and class of a known command.
type Command struct {
	Name, Profile, Region string
	Class                 commands.Class
	Args                  []string // complete, without the login
	Masks                 []string
}

func Check(args []string) (Command, error) {
	call, err := commands.Parse(args)
	if err != nil {
		return Command{Name: call.Name, Class: call.Class}, err
	}
	if call.Class == commands.Read {
		call.Bound(maxItems)
	}
	return Command{Name: call.Name, Profile: call.Profile, Region: call.Region, Class: call.Class, Args: call.Args(), Masks: call.Masks}, nil
}

// Decide is the only place that rules on commands. The guide, the helper and
// each approval use it. The error explains anything but Run.
func (s Settings) Decide(name string) (Verdict, error) {
	c, n := commands.Lookup(strings.Fields(name))
	does := "aws " + c.Name + " " + c.Class.Meaning() + ". "
	switch {
	case c.Class == commands.Unknown:
		return Never, policy.UsageError("Permit does not know this command. Check the spelling with aws help")
	case slices.Contains(s.Deny, c.Name):
		return Never, policy.Denied("The person switched off aws " + c.Name + ". If the task needs it, ask with: permit ask allow \"" + c.Name + "\"")
	case instead[c.Name] != "":
		return Never, policy.Denied("aws " + c.Name + " is a shortcut of the AWS CLI that Permit does not run. Use " + instead[c.Name])
	case c.Class == commands.Local:
		return Never, policy.Denied(does + "Only the person can run it, in their own terminal")
	case c.Class == commands.Credential:
		return Never, policy.Denied(does + "Agents never receive that. Name the secret or role in your configuration instead of reading it")
	case c.Label == '-' && n > 2:
		return Never, policy.Denied("Permit does not run waiters. Repeat the matching describe command instead")
	case c.Label == '-' || n != 2:
		return Never, policy.Denied("aws " + c.Name + " exists only in the AWS CLI. Use the service operations behind it")
	case slices.ContainsFunc(c.Options, func(o commands.Option) bool { return o.Name == "outfile" }):
		return Never, policy.Denied("aws " + c.Name + " writes its answer to a file on this Mac. Ask the person to run it")
	case c.Class == commands.Read, c.Class == commands.Data && slices.Contains(s.Allow, c.Name):
		return Run, nil
	case c.Class == commands.Data:
		return Ask, policy.Denied(does + "Ask for this command with: permit ask --reason \"why\" -- aws ... or for all of its kind with: permit ask allow \"" + c.Name + "\"")
	}
	return Ask, policy.Denied(does + "It needs an approval. Ask with: permit ask --reason \"why\" -- aws ... For lasting changes to resources that OpenTofu manages, edit the files and use permit plan")
}

// instead names the service operation behind a common shortcut.
var instead = map[string]string{
	"s3 ls":     "aws s3api list-buckets or aws s3api list-objects-v2",
	"logs tail": "aws logs filter-log-events",
	"s3 rm":     "aws s3api delete-object",
}
