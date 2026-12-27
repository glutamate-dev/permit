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
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/git"
	"github.com/glutamate-dev/permit/internal/kube"
	"github.com/glutamate-dev/permit/internal/policy"
)

// Capability is one operator switch. Individual rules can be switched off
// beneath it by their rule ID.
type Capability struct {
	ID, Label string
	Kind      string // the saved grant behind it, if any
	Needs     string
	// Warning states the consequence of switching it on.
	Warning string
}

var Capabilities = []Capability{
	{ID: "aws", Label: "AWS reads"},
	{ID: "kube", Label: "Kubernetes reads", Kind: "kubectl"},
	{ID: "kube.logs", Label: "Kubernetes pod logs", Needs: "kube",
		Warning: "Logs can contain secrets and personal data. The agent and its model provider see them unredacted."},
	{ID: "mysql", Label: "MySQL queries", Kind: "mysql",
		Warning: "All rows in the approved columns can reach the agent and its model provider."},
	{ID: "redshift", Label: "Redshift queries", Kind: "redshift",
		Warning: "All rows in the approved columns can reach the agent and its model provider."},
	{ID: "git", Label: "Git fetch and push", Kind: "git",
		Warning: "Pushes to the approved branches need no further approval and can start CI jobs."},
	{ID: "changes.kube", Label: "Propose Kubernetes changes", Needs: "kube",
		Warning: "The agent can propose changes. Each plan still needs your approval in a host terminal."},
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

// SelectedGrant pins the approval behind a switch. A grant that was revoked
// and saved again under the same name has to be switched on again.
type SelectedGrant struct{ Name, Digest string }

// Access holds the operator's switches for one checkout.
type Access struct {
	Schema  int
	On      []string
	Off     []string                 `json:",omitempty"` // rule IDs
	Grants  map[string]SelectedGrant `json:",omitempty"`
	Cluster string                   `json:",omitempty"` // for ECS proposals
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
	for kind, g := range a.Grants {
		if !slices.Contains([]string{"kubectl", "mysql", "redshift", "git"}, kind) || !policy.GrantName.MatchString(g.Name) || !policy.DigestPattern.MatchString(g.Digest) {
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

// LoadAccess resolves the switches to grants. It runs for every request of
// a live session. A stale grant disables only its own provider. Unreadable
// switches disable everything.
func LoadAccess(home, cwd string) access.Grants {
	g := access.Grants{Unavailable: map[string]string{}}
	a, _, err := ReadAccess(home, cwd)
	if err != nil {
		for _, provider := range []string{"aws", "kubectl", "mysql", "redshift", "git", "changes"} {
			g.Unavailable[provider] = errAccess.Error()
		}
		return g
	}
	g.Off = slices.Clone(a.Off)
	if !a.Enabled("kube.logs") && !slices.Contains(g.Off, "kube.logs") {
		g.Off = append(g.Off, "kube.logs")
	}
	if a.Enabled("aws") {
		if s, err := LaunchScope(home, cwd); err != nil {
			g.Unavailable["aws"] = hint("aws", err)
		} else {
			s = s.Without(a.Off)
			g.AWS = &s
		}
	}
	for _, c := range Capabilities {
		if c.Kind == "" || !a.Enabled(c.ID) {
			continue
		}
		if err := a.load(home, cwd, c.Kind, &g); err != nil {
			g.Unavailable[c.Kind] = hint(c.Kind, err)
		}
	}
	g.ChangeKube = a.Enabled("changes.kube") && g.Kubernetes != nil
	if a.Enabled("changes.ecs") && g.AWS != nil {
		cluster := g.AWS.Cluster
		if cluster == "*" {
			cluster = a.Cluster
		}
		if _, err := g.AWS.PinECS(cluster); err == nil {
			g.ChangeECS = cluster
		}
	}
	if (a.Enabled("changes.kube") || a.Enabled("changes.ecs")) && !g.ChangeKube && g.ChangeECS == "" {
		g.Unavailable["changes"] = "The access that proposals depend on is unavailable. Ask the operator to check permit access"
	}
	return g
}

// Keep host details such as paths and names out of agent feedback.
func hint(kind string, err error) string {
	if kind == "aws" {
		if errors.Is(err, ErrNoSettings) || errors.Is(err, ErrChanged) || errors.Is(err, ErrProjectChanged) || errors.Is(err, ErrNoProject) || errors.Is(err, errProject) {
			return err.Error()
		}
		return "The saved AWS scope is unavailable. Ask the operator to run permit setup"
	}
	if errors.Is(err, errGitWorkspace) {
		return err.Error()
	}
	return "The saved " + kind + " grant was revoked or changed. Ask the operator to check permit access"
}

var errGitWorkspace = errors.New("The Git grant belongs to another directory. Start the session in that checkout root")

func (a Access) load(home, cwd, kind string, g *access.Grants) error {
	selected := a.Grants[kind]
	target, err := loadSelected(home, cwd, kind, selected.Name)
	if err != nil {
		return err
	}
	if target.digest != selected.Digest {
		return policy.ErrGrant
	}
	switch grant := target.grant.(type) {
	case *kube.Grant:
		g.Kubernetes = grant
	case *git.Grant:
		g.Git = grant
	case *database.Grant:
		*g = g.WithDatabase(grant)
	}
	return nil
}

type loadedGrant struct {
	grant  namedGrant
	digest string
}

func loadSelected(home, cwd, kind, name string) (loadedGrant, error) {
	var g namedGrant
	switch kind {
	case "kubectl":
		g = &kube.Grant{}
	case "git":
		g = &git.Grant{}
	case "mysql", "redshift":
		g = &database.Grant{}
	default:
		return loadedGrant{}, policy.ErrGrant
	}
	r, err := readSelection(home, kind, name, g)
	if err != nil {
		return loadedGrant{}, err
	}
	if r.Changed() {
		return loadedGrant{}, ErrChanged
	}
	if repo, ok := g.(*git.Grant); ok {
		want, err := os.Stat(repo.Workspace)
		have, haveErr := os.Stat(cwd)
		if err != nil || haveErr != nil || !os.SameFile(want, have) {
			return loadedGrant{}, errGitWorkspace
		}
	}
	return loadedGrant{g, r.digest}, nil
}

// UsableGrants lists current grants of one kind that fit this checkout.
func UsableGrants(home, cwd, kind string) []string {
	names, err := GrantNames(home, kind)
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(names, func(name string) bool {
		_, err := loadSelected(home, cwd, kind, name)
		return err != nil
	})
}

// GrantChoice reports that the operator has to create or pick a grant or
// cluster before a capability can be switched on.
type GrantChoice struct {
	Capability Capability
	Kind       string // a grant kind, "aws" or "cluster"
	Names      []string
}

func (e *GrantChoice) Error() string {
	switch {
	case e.Kind == "aws":
		return "No AWS scope for this checkout. Run permit setup"
	case e.Kind == "cluster":
		return "Choose one ECS cluster for proposals with --cluster NAME"
	case len(e.Names) == 0:
		return fmt.Sprintf("No usable %s grant for this checkout. Open permit and press p to add one, or run permit %s save", e.Kind, e.Kind)
	}
	return fmt.Sprintf("Several %s grants are available. Choose one with --grant NAME · %s", e.Kind, strings.Join(e.Names, ", "))
}

// Choice carries the operator's answer to a GrantChoice.
type Choice struct{ Grant, Cluster string }

// SwitchOn enables capabilities and rules, including what they need.
func SwitchOn(home, cwd string, ids []string, choice Choice) error {
	return updateAccess(home, cwd, func(a *Access) (*aws.Scope, error) {
		var scope *aws.Scope
		for _, id := range ids {
			if c, ok := LookupCapability(id); ok {
				if err := a.enable(home, cwd, c, choice); err != nil {
					return nil, err
				}
				continue
			}
			if !knownRule(id) {
				return nil, errSwitch
			}
			a.Off = slices.DeleteFunc(a.Off, func(v string) bool { return v == id })
			if strings.HasPrefix(id, "aws.") {
				s, err := a.widen(home, cwd, id, scope)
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

func (a *Access) enable(home, cwd string, c Capability, choice Choice) error {
	if c.Needs != "" {
		need, _ := LookupCapability(c.Needs)
		if !a.Enabled(need.ID) {
			if err := a.enable(home, cwd, need, choice); err != nil {
				return err
			}
		}
	}
	switch c.ID {
	case "aws":
		if _, err := LaunchScope(home, cwd); errors.Is(err, ErrNoSettings) {
			return &GrantChoice{Capability: c, Kind: "aws"}
		} else if err != nil {
			return err
		}
	case "kube.logs":
		g, err := loadSelected(home, cwd, "kubectl", a.Grants["kubectl"].Name)
		if err != nil {
			return err
		}
		if k, ok := g.grant.(*kube.Grant); !ok || !k.Logs {
			return errors.New("The selected Kubernetes grant excludes logs. Revoke it and save a replacement with --logs")
		}
		a.Off = slices.DeleteFunc(a.Off, func(v string) bool { return v == "kube.logs" })
	case "changes.ecs":
		s, err := LaunchScope(home, cwd)
		if err != nil {
			return err
		}
		cluster := s.Cluster
		if cluster == "*" {
			if choice.Cluster != "" {
				a.Cluster = choice.Cluster
			}
			if cluster = a.Cluster; cluster == "" {
				return &GrantChoice{Capability: c, Kind: "cluster"}
			}
		}
		if _, err := s.Without(a.Off).PinECS(cluster); err != nil {
			return err
		}
	}
	if c.Kind != "" {
		if err := a.choose(home, cwd, c, choice.Grant); err != nil {
			return err
		}
	}
	if !a.Enabled(c.ID) {
		a.On = append(a.On, c.ID)
	}
	return nil
}

func (a *Access) choose(home, cwd string, c Capability, name string) error {
	usable := UsableGrants(home, cwd, c.Kind)
	if name == "" && slices.Contains(usable, a.Grants[c.Kind].Name) {
		name = a.Grants[c.Kind].Name
	}
	if name == "" && len(usable) == 1 {
		name = usable[0]
	}
	if !slices.Contains(usable, name) {
		return &GrantChoice{Capability: c, Kind: c.Kind, Names: usable}
	}
	g, err := loadSelected(home, cwd, c.Kind, name)
	if err != nil {
		return err
	}
	if a.Grants == nil {
		a.Grants = map[string]SelectedGrant{}
	}
	a.Grants[c.Kind] = SelectedGrant{Name: name, Digest: g.digest}
	return nil
}

// widen changes the saved AWS scope when it excludes a rule that the
// operator switches on. Everything else that the wider preset would expose
// stays off. A project file remains the limit for its checkout.
func (a *Access) widen(home, cwd, id string, s *aws.Scope) (*aws.Scope, error) {
	if s == nil {
		saved, err := LaunchScope(home, cwd)
		if err != nil {
			return nil, err
		}
		s = &saved
	}
	if _, ok := s.Rules("checkout").Lookup(id); ok {
		return s, nil
	}
	if _, review, err := ReviewCheckout(home, cwd); err != nil {
		return nil, err
	} else if review.Project {
		return nil, errors.New("This rule is limited by .permit.json. Change the project file and run permit setup --project")
	}
	next, added := s.Including(id)
	if _, ok := next.Rules("checkout").Lookup(id); !ok {
		return nil, errors.New("This rule needs a wider ECS cluster scope or another rule that is switched off. Run permit setup or permit rules")
	}
	for _, rule := range added {
		if rule != id && !slices.Contains(a.Off, rule) {
			a.Off = append(a.Off, rule)
		}
	}
	return &next, nil
}

func lockAccess(home string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(Dir(home), "access.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, policy.ErrGrant
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX) != nil {
		f.Close()
		return nil, policy.ErrGrant
	}
	return func() { f.Close() }, nil
}

func writeAccess(home, dir string, a Access) error {
	slices.Sort(a.On)
	slices.Sort(a.Off)
	a.On, a.Off = slices.Compact(a.On), slices.Compact(a.Off)
	if !a.valid() {
		return policy.ErrGrant
	}
	data, err := json.Marshal(a)
	if err != nil {
		return policy.ErrGrant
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

// Every rule a grant could provide, independent of what is selected.
func ruleCatalog() []policy.Rule {
	catalog := slices.Concat(
		aws.Scope{Preset: aws.Metadata, Cluster: "*"}.Rules("checkout").Rules,
		kube.Grant{Logs: true}.Rules("grant").Rules, git.Grant{}.Rules("grant").Rules,
		database.Grant{MySQL: &database.MySQLTarget{}}.Rules("grant").Rules, database.Grant{}.Rules("grant").Rules,
		changes.Rules("kube", "ecs"))
	return catalog
}

func knownRule(id string) bool {
	return slices.ContainsFunc(ruleCatalog(), func(r policy.Rule) bool { return r.ID == id })
}

// CapabilityRules lists the rules beneath one switch.
func CapabilityRules(id string) []policy.Rule {
	prefix := map[string][]string{
		"aws": {"aws."}, "kube": {"kube.scope", "kube.get", "kube.describe"}, "kube.logs": {"kube.logs"},
		"mysql": {"mysql."}, "redshift": {"redshift."}, "git": {"git."},
		"changes.kube": {"kube.deployment", "kube.restore"}, "changes.ecs": {"ecs."},
	}[id]
	rules := slices.DeleteFunc(ruleCatalog(), func(r policy.Rule) bool {
		return !slices.ContainsFunc(prefix, func(p string) bool { return strings.HasPrefix(r.ID, p) })
	})
	slices.SortFunc(rules, func(a, b policy.Rule) int { return strings.Compare(a.ID, b.ID) })
	return rules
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
		provider := map[string]string{"kube": "kubectl", "kube.logs": "kubectl"}[c.ID]
		if provider == "" {
			provider = c.ID
		}
		if row.On {
			row.Problem = g.Unavailable[provider]
			row.Detail = detail(g, c.ID)
			switch {
			case row.Problem != "":
			case c.ID == "changes.kube" && !g.ChangeKube:
				row.Problem = "Kubernetes access is unavailable"
			case c.ID == "changes.ecs" && g.ChangeECS == "":
				row.Problem = "Needs a role-pinned ECS cluster and its service reads"
			}
		} else if name := a.Grants[c.Kind].Name; name != "" {
			row.Detail = "grant " + name
		}
		for _, r := range CapabilityRules(c.ID) {
			if c.ID == "kube.logs" {
				break
			}
			rule := RuleSwitch{ID: r.ID, Action: r.Action, On: !slices.Contains(a.Off, r.ID)}
			if c.ID == "aws" {
				_, permitted := limit.Lookup(r.ID)
				_, active := effective.Lookup(r.ID)
				rule.Locked = project && !permitted
				rule.On = active || !row.On && permitted && rule.On
			}
			row.Rules = append(row.Rules, rule)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func detail(g access.Grants, id string) string {
	switch id {
	case "aws":
		if s := g.AWS; s != nil {
			return "…" + s.Account[8:] + " " + s.Region + " · ECS " + aws.ClusterLabel(s.Cluster)
		}
	case "kube":
		if k := g.Kubernetes; k != nil {
			return k.Name + " · " + k.Context + " · " + k.Namespace
		}
	case "mysql", "redshift":
		if d := g.Database(database.Kind(id)); d != nil {
			return d.Name + " · " + d.TargetName() + " · " + d.Database
		}
	case "git":
		if g.Git != nil {
			return g.Git.Name + " · " + g.Git.Remote + " · " + strings.Join(g.Git.Branches, " ")
		}
	case "changes.ecs":
		if g.ChangeECS != "" {
			return "ECS " + g.ChangeECS
		}
	}
	return ""
}

// NewGrantName derives an unused name, so that the operator needs none.
func NewGrantName(home, kind, base string) string {
	base = strings.ToLower(base)
	if !policy.GrantName.MatchString(base) || len(base) > 40 {
		base = kind
	}
	names, _ := GrantNames(home, kind)
	name := base
	for i := 2; slices.Contains(names, name); i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	return name
}
