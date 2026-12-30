package settings

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/policy"
)

// Capability is one operator switch. Individual rules can be switched off
// beneath it by their rule ID.
type Capability struct {
	ID, Label string
	Needs     string
	// Warning states the consequence of switching it on.
	Warning string
}

var Capabilities = []Capability{
	{ID: "aws", Label: "AWS reads"},
	{ID: "changes.ecs", Label: "Propose ECS changes", Needs: "aws",
		Warning: "The agent can propose changes. Each plan still needs your approval in a host terminal."},
}

func LookupCapability(id string) (Capability, bool) {
	for _, c := range Capabilities {
		if c.ID == id {
			return c, true
		}
	}
	return Capability{}, false
}

// Access holds the operator's switches for one checkout.
type Access struct {
	Schema  int
	On      []string
	Off     []string `json:",omitempty"` // rule IDs
	Cluster string   `json:",omitempty"` // for ECS proposals
}

// Without saved switches a checkout keeps the behavior of its AWS scope.
func defaultAccess() Access { return Access{Schema: 1, On: []string{"aws"}} }

func (a Access) Enabled(id string) bool { return slices.Contains(a.On, id) }

func (a Access) valid() bool {
	if a.Schema != 1 || !slices.IsSorted(a.On) || !slices.IsSorted(a.Off) || len(a.Off) > 512 ||
		a.Cluster != "" && !aws.SimpleID.MatchString(a.Cluster) {
		return false
	}
	for i, id := range a.On {
		c, ok := LookupCapability(id)
		if !ok || i > 0 && a.On[i-1] == id || c.Needs != "" && !a.Enabled(c.Needs) {
			return false
		}
	}
	for i, id := range a.Off {
		if !policy.Builtin(id, 1).Valid() || i > 0 && a.Off[i-1] == id {
			return false
		}
	}
	return true
}

func accessPath(home, root string) string {
	return filepath.Join(Dir(home), fmt.Sprintf("access-%x.json", sha256.Sum256([]byte(root))))
}

var errAccess = errors.New("Saved permissions are unreadable. The operator can review them with permit access reset")

func readAccess(path string) (Access, error) {
	raw, err := privateData(path, maxApproval)
	if err != nil {
		return Access{}, err
	}
	var a Access
	if bounded.DecodeJSON(raw, &a) != nil || !a.valid() {
		return Access{}, errAccess
	}
	return a, nil
}

// accessDir finds the nearest directory with switches or a scope, up to the
// repository root. It falls back to the starting directory.
func accessDir(home, cwd string) (dir string, found bool, err error) {
	root, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return "", false, err
	}
	for dir := root; dir != home && dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		for _, path := range []string{accessPath(home, dir), checkoutPath(home, dir)} {
			if _, err := os.Lstat(path); err == nil {
				return dir, true, nil
			} else if !errors.Is(err, os.ErrNotExist) {
				return "", false, err
			}
		}
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", false, err
		}
	}
	return root, false, nil
}

// AccessRoot is the directory whose switches and scope apply here.
func AccessRoot(home, cwd string) (string, error) {
	dir, _, err := accessDir(home, cwd)
	return dir, err
}

// ReadAccess returns the saved switches. The second result is false when
// neither switches nor an AWS scope exist for this checkout yet.
func ReadAccess(home, cwd string) (Access, bool, error) {
	if err := CheckDir(home, false); errors.Is(err, os.ErrNotExist) {
		return defaultAccess(), false, nil
	} else if err != nil {
		return Access{}, false, err
	}
	dir, found, err := accessDir(home, cwd)
	if err != nil {
		return Access{}, false, err
	}
	a, err := readAccess(accessPath(home, dir))
	if errors.Is(err, os.ErrNotExist) {
		return defaultAccess(), found, nil
	}
	return a, true, err
}

// LoadAccess resolves the switches to the access in force. It runs for
// every request of a live session. Unreadable switches disable everything.
func LoadAccess(home, cwd string) access.Grants {
	g := access.Grants{Unavailable: map[string]string{}}
	a, _, err := ReadAccess(home, cwd)
	if err != nil {
		g.Unavailable["aws"], g.Unavailable["changes"] = errAccess.Error(), errAccess.Error()
		return g
	}
	g.Off = slices.Clone(a.Off)
	if a.Enabled("aws") {
		if s, err := LaunchScope(home, cwd); err != nil {
			g.Unavailable["aws"] = hint(err)
		} else {
			s = s.Without(a.Off)
			g.AWS = &s
		}
	}
	if a.Enabled("changes.ecs") {
		if g.AWS != nil {
			cluster := g.AWS.Cluster
			if cluster == "*" {
				cluster = a.Cluster
			}
			if _, err := g.AWS.PinECS(cluster); err == nil {
				g.ChangeECS = cluster
			}
		}
		if g.ChangeECS == "" {
			g.Unavailable["changes"] = "The access that proposals depend on is unavailable. Ask the operator to check permit access"
		}
	}
	return g
}

// Keep host details such as paths and names out of agent feedback.
func hint(err error) string {
	for _, known := range []error{ErrNoSettings, ErrChanged, ErrProjectChanged, ErrNoProject, errProject, errPreset} {
		if errors.Is(err, known) {
			return err.Error()
		}
	}
	return "The saved AWS scope is unavailable. Ask the operator to run permit setup"
}

// ErrNoCluster asks the operator for the one cluster that proposals target.
var ErrNoCluster = errors.New("Choose one ECS cluster for proposals with --cluster NAME")

// SwitchOn enables capabilities and rules, including what they need. The
// cluster selects the target of ECS proposals and may be empty.
func SwitchOn(home, cwd string, ids []string, cluster string) error {
	return updateAccess(home, cwd, func(a *Access) (*aws.Scope, error) {
		var scope *aws.Scope
		for _, id := range ids {
			if c, ok := LookupCapability(id); ok {
				if err := a.enable(home, cwd, c, cluster); err != nil {
					return nil, err
				}
				continue
			}
			if !knownRule(id) {
				return nil, errSwitch
			}
			a.Off = slices.DeleteFunc(a.Off, func(v string) bool { return v == id })
			if strings.HasPrefix(id, "aws.") {
				s, err := a.lift(home, cwd, id, scope)
				if err != nil {
					return nil, err
				}
				if s != nil {
					scope = s
				}
			}
		}
		return scope, nil
	})
}

// SwitchOff disables capabilities with everything that depends on them, or
// individual rules.
func SwitchOff(home, cwd string, ids []string) error {
	return updateAccess(home, cwd, func(a *Access) (*aws.Scope, error) {
		for _, id := range ids {
			if _, ok := LookupCapability(id); ok {
				a.On = slices.DeleteFunc(a.On, func(v string) bool {
					c, _ := LookupCapability(v)
					return v == id || c.Needs == id
				})
				continue
			}
			if !knownRule(id) {
				return nil, errSwitch
			}
			a.Off = append(a.Off, id)
		}
		return nil, nil
	})
}

// ResetAccess returns to AWS reads only and replaces an unreadable file.
func ResetAccess(home, cwd string) error {
	if err := CheckDir(home, true); err != nil {
		return err
	}
	unlock, err := lockAccess(home)
	if err != nil {
		return err
	}
	defer unlock()
	dir, _, err := accessDir(home, cwd)
	if err != nil {
		return err
	}
	return writeAccess(home, dir, defaultAccess())
}

var errSwitch = policy.UsageError("Unknown capability or rule. Run permit access to see both")

func (a *Access) enable(home, cwd string, c Capability, cluster string) error {
	if need, ok := LookupCapability(c.Needs); ok && !a.Enabled(need.ID) {
		if err := a.enable(home, cwd, need, cluster); err != nil {
			return err
		}
	}
	s, err := LaunchScope(home, cwd)
	if err != nil {
		return err
	}
	if c.ID == "changes.ecs" {
		target := s.Cluster
		if target == "*" {
			if cluster != "" {
				a.Cluster = cluster
			}
			if target = a.Cluster; target == "" {
				return ErrNoCluster
			}
		}
		if _, err := s.Without(a.Off).PinECS(target); err != nil {
			return err
		}
	}
	if !a.Enabled(c.ID) {
		a.On = append(a.On, c.ID)
	}
	return nil
}

// lift removes an exclusion from the saved AWS scope when the operator
// switches a read on. A project file remains the limit for its checkout.
func (a *Access) lift(home, cwd, id string, s *aws.Scope) (*aws.Scope, error) {
	if s == nil {
		saved, err := LaunchScope(home, cwd)
		if err != nil {
			return nil, err
		}
		s = &saved
	}
	if !s.Excludes(id) {
		return s, nil
	}
	if _, review, err := ReviewCheckout(home, cwd); err != nil {
		return nil, err
	} else if review.Project {
		return nil, errors.New("This rule is limited by .permit.json. Change the project file and run permit setup --project")
	}
	next := s.Including(id)
	if next.Excludes(id) {
		return nil, errors.New("This rule needs a wider ECS cluster scope or another rule that is switched off. Run permit setup or permit rules")
	}
	return &next, nil
}

func lockAccess(home string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(Dir(home), "access.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, policy.ErrApproval
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX) != nil {
		f.Close()
		return nil, policy.ErrApproval
	}
	return func() { f.Close() }, nil
}

func writeAccess(home, dir string, a Access) error {
	slices.Sort(a.On)
	slices.Sort(a.Off)
	a.On, a.Off = slices.Compact(a.On), slices.Compact(a.Off)
	if !a.valid() {
		return policy.ErrApproval
	}
	data, err := json.Marshal(a)
	if err != nil {
		return policy.ErrApproval
	}
	return publish(accessPath(home, dir), append(data, '\n'), false)
}

// Narrow first. If saving a wider scope fails, the extra exclusions remain
// and nothing has been exposed.
func updateAccess(home, cwd string, change func(*Access) (*aws.Scope, error)) error {
	if err := CheckDir(home, true); err != nil {
		return err
	}
	unlock, err := lockAccess(home)
	if err != nil {
		return err
	}
	defer unlock()
	a, found, err := ReadAccess(home, cwd)
	if err != nil {
		return err
	}
	if !found {
		// AWS is optional. Leave it off until there is a scope for it.
		a.On = nil
	}
	scope, err := change(&a)
	if err != nil {
		return err
	}
	dir, _, err := accessDir(home, cwd)
	if err != nil {
		return err
	}
	if err := writeAccess(home, dir, a); err != nil || scope == nil {
		return err
	}
	saved, err := LaunchScope(home, cwd)
	if err != nil || saved == *scope {
		return err
	}
	_, err = Checkout(home, dir, scope)
	return err
}

// CapabilityRules lists every rule beneath one switch, independent of what
// is selected.
func CapabilityRules(id string) []policy.Rule {
	switch id {
	case "aws":
		return aws.Scope{Cluster: "*"}.Rules("checkout").Rules
	case "changes.ecs":
		return changes.ECS().Rules()
	}
	return nil
}

func knownRule(id string) bool {
	return aws.Excludable(id) || slices.ContainsFunc(changes.Rules(), func(r policy.Rule) bool { return r.ID == id })
}

// Switch is the operator's view of one capability.
type Switch struct {
	Capability
	On      bool
	Detail  string // what it reaches
	Problem string // why it is on but unusable
	Rules   []RuleSwitch
}

type RuleSwitch struct {
	ID, Action string
	On         bool
	Locked     bool // .permit.json excludes it
}

// Switches describes the current permissions of one checkout.
func Switches(home, cwd string) ([]Switch, error) {
	a, found, err := ReadAccess(home, cwd)
	if err != nil {
		return nil, err
	}
	if !found {
		a.On = nil // nothing is configured yet
	}
	g := LoadAccess(home, cwd)
	project := false
	limit := policy.Snapshot{}
	if s, review, err := ReviewCheckout(home, cwd); err == nil {
		project, limit = review.Project, s.Rules("checkout")
	}
	effective := g.Rules("checkout")
	var rows []Switch
	for _, c := range Capabilities {
		row := Switch{Capability: c, On: a.Enabled(c.ID)}
		if row.On {
			switch c.ID {
			case "aws":
				row.Problem = g.Unavailable["aws"]
				if s := g.AWS; s != nil {
					row.Detail = "…" + s.Account[8:] + " " + s.Region + " · ECS " + aws.ClusterLabel(s.Cluster)
				}
			case "changes.ecs":
				if g.ChangeECS == "" {
					row.Problem = "Needs a role-pinned ECS cluster and its service reads"
				} else {
					row.Detail = "ECS " + g.ChangeECS
				}
			}
		}
		for _, r := range CapabilityRules(c.ID) {
			rule := RuleSwitch{ID: r.ID, Action: r.Action, On: !slices.Contains(a.Off, r.ID)}
			if c.ID == "aws" {
				_, permitted := limit.Lookup(r.ID)
				_, active := effective.Lookup(r.ID)
				rule.Locked = project && !permitted
				rule.On = active || !row.On && permitted && rule.On
			}
			row.Rules = append(row.Rules, rule)
		}
		if c.ID == "aws" {
			// Single reads have no rule of their own. List the excluded ones.
			for _, id := range slices.Compact(slices.Sorted(slices.Values(slices.Concat(a.Off, limit.Excluded)))) {
				listed := slices.ContainsFunc(row.Rules, func(r RuleSwitch) bool { return r.ID == id })
				if aws.Excludable(id) && !listed {
					row.Rules = append(row.Rules, RuleSwitch{ID: id, Locked: project && slices.Contains(limit.Excluded, id)})
				}
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}
