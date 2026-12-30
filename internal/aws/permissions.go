package aws

import (
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/policy"
)

const (
	Diagnostics = "ecs-diagnostics"
	Metadata    = "aws-metadata"
)

func (s Scope) PresetName() string {
	if s.Preset == "" {
		return Diagnostics
	}
	return s.Preset
}

// Each preset includes everything that a lower one allows.
func presetRank(name string) int {
	return slices.Index([]string{Diagnostics, Metadata, AllReads}, name)
}

func (s Scope) exclusions() []string {
	if s.Deny == "" {
		return nil
	}
	return strings.Split(s.Deny, ",")
}

func Selection(preset, cluster, deny string) (Scope, error) {
	s := Scope{Preset: preset, Cluster: LocalCluster(cluster), Deny: deny}
	if !s.validSelection() {
		return Scope{}, policy.UsageError("Choose a built-in preset, a valid cluster and known AWS rule IDs")
	}
	return s, nil
}

func (s Scope) validSelection() bool {
	if s.Cluster != "" && s.Cluster != "*" && !SimpleID.MatchString(s.Cluster) {
		return false
	}
	if presetRank(s.PresetName()) < 0 {
		return false
	}
	denied := s.exclusions()
	for i, id := range denied {
		if !excludable(id) || slices.Contains(denied[:i], id) {
			return false
		}
	}
	return true
}

func diagnostic(key string) bool {
	switch key {
	case "sts get-caller-identity", "ecs list-clusters", "ecs describe-clusters",
		"ecs list-services", "ecs describe-services", SummaryKey,
		"ecs describe-task-definition", "ecs list-tasks", "ecs describe-tasks", "ecs list-container-instances", "ecs describe-container-instances":
		return true
	}
	return false
}

// Identity verification is a mandatory host precondition. A denial of the
// public STS read still prevents the agent from requesting its result.
func (s Scope) Restriction(op Operation) error {
	if slices.Contains(s.exclusions(), op.Ref().ID) {
		return policy.ScopeError("This read is explicitly disabled by the operator")
	}
	if presetRank(s.PresetName()) < presetRank(Metadata) && !diagnostic(op.Key) {
		return policy.ScopeError("Read outside the selected preset. Run permit rules")
	}
	if s.Cluster == "" && op.NeedsCluster() {
		return policy.ScopeError("ECS cluster reads are disabled for this checkout")
	}
	if op.Key == SummaryKey {
		for _, key := range []string{"ecs list-services", "ecs describe-services"} {
			if s.Restriction(operations[key]) != nil {
				return policy.ScopeError("A required ECS read is disabled by the operator")
			}
		}
	}
	return nil
}

// Reads drives help, the console and the operator's policy snapshot.
// The broker always validates the original request independently.
func (s Scope) Reads() map[string]Operation {
	reads := make(map[string]Operation)
	if !s.validSelection() {
		return reads
	}
	add := func(op Operation) {
		if s.Restriction(op) != nil {
			return
		}
		op = op.clone()
		if s.Cluster == "*" || s.Cluster == "default" {
			for i := range op.Options {
				if op.Options[i].Name == "cluster" {
					op.Options[i].Optional = true
				}
			}
		}
		reads[op.Key] = op
	}
	for _, op := range operations {
		add(op)
	}
	add(summaryOperation)
	return reads
}

func (s Scope) PreviewScope(source string) policy.Scope {
	scope := policy.Scope{Source: source, Region: s.Region, Cluster: ClusterLabel(s.Cluster), Preset: s.PresetName()}
	if source != "session" && len(s.Account) == 12 {
		scope.Account = s.Account[8:]
		scope.RolePinned = s.RoleID != ""
	}
	return scope
}

func (s Scope) Rules(source string) policy.Snapshot {
	var rules []policy.Rule
	for _, op := range s.Reads() {
		rules = append(rules, op.rule(s.Cluster))
	}
	if s.PresetName() == AllReads && s.validSelection() && !slices.Contains(s.exclusions(), ReadsID) {
		rules = append(rules, s.readsRule())
	}
	snapshot := policy.Effective(s.PreviewScope(source), rules...)
	snapshot.Excluded = s.exclusions()
	slices.Sort(snapshot.Excluded)
	return snapshot
}

func (s Scope) Summary() string {
	label := s.PresetName()
	if label == Metadata {
		label += " · account-wide + global"
	} else if label == AllReads {
		label += " · every read, secrets masked"
	}
	if s.Deny != "" {
		label += " · limits applied"
	}
	return label
}

// A changes launch adds the ability to submit a plan for host review.
// Its state inspection requires these reads within one pinned cluster.
func (s Scope) CanPropose() bool {
	if s.ValidateLocal() != nil || s.RoleID == "" || !SimpleID.MatchString(s.Cluster) {
		return false
	}
	for _, key := range []string{"ecs describe-services", "ecs describe-task-definition"} {
		if s.Restriction(operations[key]) != nil {
			return false
		}
	}
	return true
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

// Without adds operator exclusions. Other rule IDs do not apply here.
func (s Scope) Without(ids []string) Scope {
	denied := s.exclusions()
	for _, id := range ids {
		next := s
		next.Deny = id
		if strings.HasPrefix(id, "aws.") && next.validSelection() && !slices.Contains(denied, id) {
			denied = append(denied, id)
		}
	}
	s.Deny = strings.Join(denied, ",")
	return s
}

// Including lifts an exclusion or selects the wider preset for one rule. It
// also returns every rule that this newly exposes.
func (s Scope) Including(id string) (Scope, []string) {
	next := s
	next.Deny = strings.Join(slices.DeleteFunc(s.exclusions(), func(v string) bool { return v == id }), ",")
	if id == ReadsID {
		// This rule stands for every read, so nothing else is newly exposed.
		next.Preset = AllReads
		return next, []string{id}
	}
	if _, ok := next.Rules("checkout").Lookup(id); !ok && next.PresetName() == Diagnostics {
		next.Preset = Metadata
	}
	var added []string
	before := s.Rules("checkout")
	for _, r := range next.Rules("checkout").Rules {
		if _, ok := before.Lookup(r.ID); !ok {
			added = append(added, r.ID)
		}
	}
	return next, added
}

// ForChanges keeps only what a plan depends on. The inspection reads are
// mandatory, so later toggles of unrelated reads cannot make a plan stale.
func (s Scope) ForChanges(cluster string) (Scope, error) {
	s, err := s.PinECS(cluster)
	if err != nil {
		return Scope{}, err
	}
	s.Preset, s.Deny = Diagnostics, ""
	return s, nil
}

// Within reports whether a proposed AWS selection stays inside an approved
// scope. Check pins separately because the same operation can target more
// clusters. Keep explicit exclusions even when a preset currently hides them.
func (s Scope) Within(approved Scope) bool {
	if s.ValidateLocal() != nil || approved.ValidateLocal() != nil ||
		s.Profile != approved.Profile || s.Account != approved.Account || s.RoleID != approved.RoleID || s.Region != approved.Region ||
		s.Cluster != "" && approved.Cluster != "*" && s.Cluster != approved.Cluster ||
		presetRank(s.PresetName()) > presetRank(approved.PresetName()) {
		return false
	}
	denied := s.exclusions()
	for _, id := range approved.exclusions() {
		if !slices.Contains(denied, id) {
			return false
		}
	}
	allowed := approved.Reads()
	for key := range s.Reads() {
		if _, ok := allowed[key]; !ok {
			return false
		}
	}
	return true
}
