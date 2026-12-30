// Package aws decides which AWS commands an agent may run and what a response
// may contain. It never invokes an AWS client.
package aws

import (
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/policy"
)

var (
	AccountID     = regexp.MustCompile(`^[0-9]{12}$`)
	RoleIDPattern = regexp.MustCompile(`^AROA[A-Z0-9]{12,60}$`)
)

// Profile is an AWS login that a person connected. Agents may read with it.
type Profile struct {
	Name, Account, Region string
	// RoleID stays the same across sign-ins and changes if the role is
	// replaced. It is empty for a login that is not a role.
	RoleID string `json:",omitempty"`
	Role   string `json:",omitempty"`
}

func (p Profile) Valid() bool {
	return commands.ValidProfile(p.Name) && AccountID.MatchString(p.Account) && commands.ValidRegion(p.Region) && (p.RoleID == "" || RoleIDPattern.MatchString(p.RoleID))
}

// Settings is everything that a person can customize about reads.
type Settings struct {
	Profiles []Profile
	Allow    []string `json:",omitempty"` // commands that return stored content
	Deny     []string `json:",omitempty"` // commands that never run
}

func (s Settings) Valid() bool {
	for i, p := range s.Profiles {
		if !p.Valid() || slices.ContainsFunc(s.Profiles[:i], func(q Profile) bool { return q.Name == p.Name }) {
			return false
		}
	}
	for _, name := range s.Allow {
		if CanAllow(name) != nil {
			return false
		}
	}
	for _, name := range s.Deny {
		if CanDeny(name) != nil {
			return false
		}
	}
	return true
}

func known(name string) (commands.Command, error) {
	c, n := commands.Lookup(strings.Fields(name))
	if c.Class == commands.Unknown || c.Label == '-' || c.Name != name || n != 2 {
		return c, policy.UsageError("Name one AWS operation, such as \"logs filter-log-events\"")
	}
	return c, nil
}

// CanAllow reports whether a person can let agents run this command without
// asking. That is possible for reads only.
func CanAllow(name string) error {
	c, err := known(name)
	switch {
	case err != nil:
		return err
	case c.Class == commands.Credential:
		return policy.Denied("aws " + name + " " + c.Class.Meaning() + ". Agents never receive that")
	case c.Class == commands.Local:
		return policy.Denied("aws " + name + " " + c.Class.Meaning() + ". Only the person can run it, in their own terminal")
	case c.Class.Changes():
		return policy.Denied("aws " + name + " " + c.Class.Meaning() + ". Each change needs its own approval, so it cannot be allowed in general")
	case slices.ContainsFunc(c.Options, func(o commands.Option) bool { return o.Name == "outfile" }):
		return policy.Denied("aws " + name + " writes its answer to a file on this Mac. Ask the person to run it")
	}
	return nil
}

func CanDeny(name string) error {
	_, err := known(name)
	return err
}

// With returns the settings after a person allowed or denied commands.
func (s Settings) With(allow bool, names []string) Settings {
	out := Settings{Profiles: s.Profiles}
	listed := func(name string) bool { return slices.Contains(names, name) }
	out.Allow = slices.DeleteFunc(slices.Clone(s.Allow), listed)
	out.Deny = slices.DeleteFunc(slices.Clone(s.Deny), listed)
	for _, name := range names {
		if !allow {
			out.Deny = append(out.Deny, name)
		} else if c, _ := commands.Lookup(strings.Fields(name)); c.Class == commands.Data {
			out.Allow = append(out.Allow, name) // ordinary reads need no entry
		}
	}
	slices.Sort(out.Allow)
	slices.Sort(out.Deny)
	out.Allow, out.Deny = slices.Compact(out.Allow), slices.Compact(out.Deny)
	return out
}

// Connected finds the login for a request.
func (s Settings) Connected(name string) (Profile, error) {
	if len(s.Profiles) == 0 {
		return Profile{}, policy.Denied("No AWS profile is connected yet. Ask for one with: permit ask connect PROFILE. permit guide lists the names")
	}
	var names []string
	for _, p := range s.Profiles {
		if p.Name == name || name == "" && len(s.Profiles) == 1 {
			return p, nil
		}
		names = append(names, p.Name)
	}
	list := strings.Join(names, ", ")
	if name == "" {
		return Profile{}, policy.UsageError("Several profiles are connected. Add --profile with one of: " + list)
	}
	var choices []string
	for _, p := range s.Profiles {
		choices = append(choices, "--profile "+p.Name+" (account "+p.Account+", "+p.Region+")")
	}
	return Profile{}, policy.Denied("The profile " + name + " is not connected. If the account is right, use " + strings.Join(choices, " or ") + ". To connect the requested profile, run permit ask connect " + name)
}

var ErrSettings = errors.New("Permit cannot read its settings, so nothing runs. The person can look at them with permit")
