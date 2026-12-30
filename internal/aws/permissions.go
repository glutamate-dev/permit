package aws

import (
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/policy"
)

// ReadsID is the rule behind every read in the catalog.
const ReadsID = "aws.reads"

func readsRef() policy.Ref    { return policy.Builtin(ReadsID, 2) }
func identityRef() policy.Ref { return policy.Builtin(ruleID(IdentityKey), 2) }
func summaryRef() policy.Ref  { return policy.Builtin(ruleID(SummaryKey), 2) }

// ruleID names one read for an exclusion.
func ruleID(key string) string { return "aws." + strings.ReplaceAll(key, " ", ".") }

// Excludable reports whether an operator can switch off this rule or read.
func Excludable(id string) bool {
	key, ok := strings.CutPrefix(id, "aws.")
	if !ok {
		return false
	}
	words := strings.SplitN(key, ".", 2)
	return id == ReadsID || len(words) == 2 && permitted(words) == nil
}

func (s Scope) exclusions() []string {
	if s.Deny == "" {
		return nil
	}
	return strings.Split(s.Deny, ",")
}

// Selection checks limits that are not bound to a login yet.
func Selection(cluster, deny string) (Scope, error) {
	s := Scope{Cluster: LocalCluster(cluster), Deny: deny}
	if !s.validSelection() {
		return Scope{}, policy.UsageError("Choose a valid cluster and known AWS rule IDs")
	}
	return s, nil
}

func (s Scope) validSelection() bool {
	if s.Cluster != "" && s.Cluster != "*" && !SimpleID.MatchString(s.Cluster) {
		return false
	}
	denied := s.exclusions()
	for i, id := range denied {
		if !Excludable(id) || slices.Contains(denied[:i], id) {
			return false
		}
	}
	return true
}

// Restriction explains why the operator's limits exclude a read. Verifying
// the identity is the host's own precondition. Switching off the public
// identity read only prevents an agent from requesting its result.
func (s Scope) Restriction(key string) error {
	denied := s.exclusions()
	if slices.Contains(denied, ruleID(key)) {
		return policy.ScopeError("This read is explicitly disabled by the operator")
	}
	if key == IdentityKey {
		return nil
	}
	if slices.Contains(denied, ReadsID) {
		return policy.ScopeError("AWS reads are disabled by the operator")
	}
	if key == SummaryKey {
		for _, step := range []string{"ecs list-services", "ecs describe-services"} {
			if slices.Contains(denied, ruleID(step)) {
				return policy.ScopeError("A required ECS read is disabled by the operator")
			}
		}
		key = "ecs list-services"
	}
	if s.Cluster == "*" || !strings.HasPrefix(key, "ecs ") || slices.Contains(accountWide, key) {
		return nil
	}
	if s.Cluster == "" {
		return policy.ScopeError("ECS cluster reads are disabled for this checkout")
	}
	if !takesCluster(key) {
		return policy.ScopeError("Permit cannot limit this command to one ECS cluster. Ask the operator to run it")
	}
	return nil
}

// Reads lists every permitted read for help and the console, Permit's own
// first. The broker always validates the original request independently.
func (s Scope) Reads() []string {
	if !s.validSelection() {
		return nil
	}
	var all []string
	for _, service := range commands.Services() {
		all = append(all, s.ServiceReads(service)...)
	}
	slices.Sort(all)
	for _, key := range []string{IdentityKey, SummaryKey} {
		all = slices.DeleteFunc(all, func(k string) bool { return k == key })
		if s.Restriction(key) == nil {
			all = slices.Insert(all, 0, key)
		}
	}
	return all
}

// ServiceReads lists the permitted reads of one service.
func (s Scope) ServiceReads(service string) []string {
	reads := commands.Reads(service)
	if service == "ecs" {
		reads = append(reads, SummaryKey)
		slices.Sort(reads)
	}
	return slices.DeleteFunc(reads, func(key string) bool {
		return strings.Count(key, " ") != 1 || s.Restriction(key) != nil
	})
}

// Syntax shows how to call a read.
func Syntax(key string) string {
	if key == SummaryKey {
		return key + " [--cluster VALUE]"
	}
	c, _ := commands.Lookup(strings.Fields(key))
	return c.Syntax()
}

func (s Scope) PreviewScope(source string) policy.Scope {
	scope := policy.Scope{Source: source, Region: s.Region, Cluster: ClusterLabel(s.Cluster)}
	if source != "session" && len(s.Account) == 12 {
		scope.Account = s.Account[8:]
		scope.RolePinned = s.RoleID != ""
	}
	return scope
}

// Rules describes what this scope allows. The catalog digest makes a changed
// set of reads visible in a rules diff.
func (s Scope) Rules(source string) policy.Snapshot {
	var rules []policy.Rule
	add := func(key string, r policy.Rule) {
		if s.validSelection() && s.Restriction(key) == nil {
			r.Effect, r.Capability = policy.Allow, "aws.reads"
			rules = append(rules, r)
		}
	}
	add(IdentityKey, policy.Rule{Ref: identityRef(), Action: IdentityKey, Requires: []string{"sts:GetCallerIdentity"},
		Limits: []string{"verified identity"}, Fields: []string{"Account"},
		Example: "aws " + IdentityKey, Blocked: "aws " + IdentityKey + " --debug"})
	example := "aws " + SummaryKey
	if s.Cluster != "*" {
		example += " --cluster " + s.Cluster
	}
	add(SummaryKey, policy.Rule{Ref: summaryRef(), Action: SummaryKey, Requires: []string{"ecs:ListServices", "ecs:DescribeServices"},
		Options: []policy.Option{{Name: "cluster", Optional: s.Cluster == "*", Limit: "session cluster", Resource: true}},
		Limits:  []string{"verified identity", "ECS cluster scope", "up to 100 services in batches of 10"},
		Fields: []string{"cluster", "services.serviceName", "services.status", "services.runningCount",
			"services.desiredCount", "services.pendingCount", "unknown", "_permitTruncated"},
		Names: []string{"cluster", "services.serviceName"}, Example: example, Blocked: example + " --debug"})
	limits := []string{"verified identity", "approved region", "up to 1000 items unless max-items is specified",
		"no waiters, stored content, credentials or changes", "commands of " + commands.Version() + " catalog " + commands.Digest()}
	if s.Cluster != "*" {
		limits = append(limits, "ECS cluster scope")
	}
	add(ReadsID, policy.Rule{Ref: readsRef(), Action: "aws reads", Group: true,
		Requires: []string{"the IAM read action of each command"}, Limits: limits,
		Fields:  []string{"the full response with recognized secrets masked"},
		Names:   []string{"reviewed resource names of common reads"},
		Example: "aws rds describe-db-snapshots --max-items 20", Blocked: "aws rds describe-db-snapshots --endpoint-url https://example.com"})
	snapshot := policy.Effective(s.PreviewScope(source), rules...)
	snapshot.Excluded = s.exclusions()
	slices.Sort(snapshot.Excluded)
	return snapshot
}

func (s Scope) Summary() string {
	label := "Every read · secrets masked"
	if s.Deny != "" {
		label += " · limits applied"
	}
	return label
}

// A changes launch adds the ability to submit a plan for host review.
// Its state inspection requires these reads within one pinned cluster.
func (s Scope) CanPropose() bool {
	return s.ValidateLocal() == nil && s.RoleID != "" && SimpleID.MatchString(s.Cluster) &&
		s.Restriction("ecs describe-services") == nil && s.Restriction("ecs describe-task-definition") == nil
}

func (s Scope) PinECS(cluster string) (Scope, error) {
	if s.ValidateLocal() != nil || s.RoleID == "" || !SimpleID.MatchString(cluster) || s.Cluster != "*" && s.Cluster != cluster {
		return Scope{}, policy.ScopeError("Select one permitted ECS cluster in a role-pinned checkout. Run permit setup to review the role")
	}
	s.Cluster = cluster
	if !s.CanPropose() {
		return Scope{}, policy.ScopeError("Required ECS inspection reads are disabled")
	}
	return s, nil
}

// ForChanges keeps only what a plan depends on. The inspection reads are
// mandatory, so later toggles of unrelated reads cannot make a plan stale.
func (s Scope) ForChanges(cluster string) (Scope, error) {
	s, err := s.PinECS(cluster)
	if err != nil {
		return Scope{}, err
	}
	s.Deny = ""
	return s, nil
}

// Without adds operator exclusions. Other rule IDs do not apply here.
func (s Scope) Without(ids []string) Scope {
	denied := s.exclusions()
	for _, id := range ids {
		if Excludable(id) && !slices.Contains(denied, id) {
			denied = append(denied, id)
		}
	}
	s.Deny = strings.Join(denied, ",")
	return s
}

// Including lifts one exclusion.
func (s Scope) Including(id string) Scope {
	s.Deny = strings.Join(slices.DeleteFunc(s.exclusions(), func(v string) bool { return v == id }), ",")
	return s
}

// Excludes reports whether the operator's limits leave out a rule or read.
func (s Scope) Excludes(id string) bool {
	if id == ReadsID {
		return slices.Contains(s.exclusions(), id)
	}
	return s.Restriction(strings.Replace(strings.TrimPrefix(id, "aws."), ".", " ", 1)) != nil
}

// Within reports whether proposed limits stay inside an approved scope.
func (s Scope) Within(approved Scope) bool {
	if s.ValidateLocal() != nil || approved.ValidateLocal() != nil ||
		s.Profile != approved.Profile || s.Account != approved.Account || s.RoleID != approved.RoleID || s.Region != approved.Region ||
		s.Cluster != "" && approved.Cluster != "*" && s.Cluster != approved.Cluster {
		return false
	}
	denied := s.exclusions()
	return !slices.ContainsFunc(approved.exclusions(), func(id string) bool { return !slices.Contains(denied, id) })
}
