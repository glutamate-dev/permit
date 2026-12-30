// Package aws decides which AWS commands a session may run and what a
// response may contain. It never invokes an AWS client.
package aws

import (
	"regexp"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/policy"
)

const (
	// IdentityKey returns the account only, because the full answer can name
	// the person who signed in.
	IdentityKey = "sts get-caller-identity"
	// SummaryKey is Permit's own. It combines two ECS reads.
	SummaryKey = "ecs service-status"

	maxItems = 1000
)

var SimpleID = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,254}$`)

// Read is built only by Compile. Only these arguments may be dispatched.
// Rejected input is never retained.
type Read struct {
	Command   []string
	Requested []policy.Resource
	Masks     []string // response fields that hold secrets
}

func (r Read) Key() string { return r.Command[0] + " " + r.Command[1] }

// Compile checks a request against the catalog and the operator's limits. A
// preview uses the same path, so it cannot differ from the live decision.
func (s Scope) Compile(args []string, source string) (Read, policy.Decision) {
	r, action, condition, err := s.compile(args)
	ref, reason := readsRef(), "Catalogued read. Recognized secrets are masked, others may remain"
	switch action {
	case IdentityKey:
		ref, reason = identityRef(), "Returns the verified account only"
	case SummaryKey:
		ref, reason = summaryRef(), "Combines two permitted ECS reads"
	}
	if err != nil && action == "unknown" {
		ref = policy.Builtin(condition, 1)
	}
	d := policy.Decide(ref, action, condition, reason, err)
	scope := s.PreviewScope(source)
	d.Scope = &scope
	if err != nil {
		return Read{}, d
	}
	return r, d
}

// Preview decides on an operation without its options, for help.
func (s Scope) Preview(words []string) (string, policy.Decision) {
	key := strings.Join(words, " ")
	err := permitted(words)
	if err == nil {
		err = s.Restriction(key)
	}
	action, reason := "unknown", "Returns the full response with recognized secrets masked"
	if KnownAction(key) {
		action = key
	}
	switch key {
	case IdentityKey:
		reason = "Returns the verified account only"
	case SummaryKey:
		reason = "Permit's own summary of up to 100 services"
	}
	return key, policy.Decide(readsRef(), action, ReadsID, reason, err)
}

// The condition names the check that decided. Explanations show it and never
// need to match on an error message.
func (s Scope) compile(args []string) (r Read, action, condition string, err error) {
	action = "unknown"
	if s.ValidateLocal() != nil {
		return r, action, "aws.scope", policy.ScopeError("Missing or invalid AWS scope")
	}
	i := OperationIndex(args)
	if i < 0 {
		return r, action, "aws.options", policy.Denied("Global option outside policy. Use aws help")
	}
	if i+2 > len(args) {
		return r, action, "aws.syntax", policy.UsageError("Expected a service and operation. Run aws help")
	}
	words := args[i:]
	key := words[0] + " " + words[1]
	if KnownAction(key) {
		action = key
	}
	if err := permitted(words); err != nil {
		return r, action, "aws.catalog", err
	}
	if err := s.Restriction(key); err != nil {
		return r, action, "aws.permission", err
	}
	if key == SummaryKey {
		// The summary takes the cluster of the read it starts with.
		args = slices.Clone(args)
		args[i+1] = "list-services"
	}
	call, err := commands.Parse(args, s.Region)
	if err != nil {
		return r, action, "aws.options", err
	}
	if err := s.withinCluster(key, call); err != nil {
		return r, action, "aws.ecs.cluster", err
	}
	r.Requested = s.requested(key, call)
	switch key {
	case SummaryKey:
		cluster, err := s.summaryCluster(call)
		if err != nil {
			return r, action, "aws.options", err
		}
		r.Command = []string{"ecs", "service-status", "--cluster", cluster}
		r.Requested = []policy.Resource{{Kind: "cluster", Name: cluster}}
	default:
		call.Bound(maxItems)
		r.Command, r.Masks = call.Args(), call.Masks
	}
	return r, action, ReadsID, nil
}

// permitted accepts service operations that only read. The catalog decides
// what a command does. A command that it does not know counts as a change.
func permitted(words []string) error {
	if words[0]+" "+words[1] == SummaryKey {
		return nil
	}
	c, n := commands.Lookup(words)
	switch {
	case c.Class != commands.Read:
		return policy.Denied(refusal(c))
	case strings.Contains(c.Name, " wait "):
		return policy.Denied("Permit does not run waiters. Repeat the matching describe command instead")
	case c.Name == "s3 ls":
		return policy.Denied("Use aws s3api list-buckets or aws s3api list-objects-v2 instead of aws s3 ls")
	case n != 2 || c.Label == '-':
		return policy.Denied("aws " + c.Name + " exists only in the AWS CLI. Use the service operations behind it")
	}
	return nil
}

// refusal says what a command would do and what an agent can do instead.
func refusal(c commands.Command) string {
	if c.Class == commands.Unknown {
		return "Permit does not know this command, so it counts as a change. Check the spelling with aws help"
	}
	text := "aws " + c.Name + " " + c.Class.Meaning() + ". "
	switch c.Class {
	case commands.Data:
		return text + "Ask the operator to run it and share what you need"
	case commands.Credential:
		return text + "Agents never receive one through Permit"
	case commands.Local:
		return text + "Only the operator can run it"
	}
	if c.Name == "ecs update-service" {
		return text + "Use permit changes propose if the operator has switched on proposals"
	}
	return text + "This session is read-only. Describe the change to the operator"
}

// Only names from the command catalog can enter history. Never use
// caller-supplied strings as action labels, even if they look like AWS names.
func KnownAction(key string) bool {
	if key == SummaryKey {
		return true
	}
	c, n := commands.Lookup(strings.Fields(key))
	return c.Class != commands.Unknown && n == 2 && c.Name == key
}

// OperationIndex skips the global options that may precede the service. It
// returns -1 for any other option.
func OperationIndex(args []string) int {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "--") {
		key, _, inline := strings.Cut(args[i][2:], "=")
		switch key {
		case "no-cli-pager":
		case "region", "output":
			if !inline {
				i++
			}
		default:
			return -1
		}
		i++
	}
	return i
}

// Reads of the account itself. They name no cluster and stay available when
// the operator limits ECS to one.
var accountWide = []string{"ecs list-clusters", "ecs describe-task-definition", "ecs list-task-definition-families",
	"ecs list-task-definitions", "ecs describe-capacity-providers"}

var clusterOptions = []string{"cluster", "clusters", "cluster-arn"}

func takesCluster(key string) bool {
	c, _ := commands.Lookup(strings.Fields(key))
	return slices.ContainsFunc(c.Options, func(o commands.Option) bool { return slices.Contains(clusterOptions, o.Name) })
}

// withinCluster holds ECS reads to the one cluster of a limited scope. The
// caller has to name it, because some reads cover every cluster otherwise.
func (s Scope) withinCluster(key string, call commands.Call) error {
	if s.Cluster == "*" || !strings.HasPrefix(key, "ecs ") {
		return nil
	}
	named := false
	for _, option := range call.Set() {
		for _, v := range call.Values(option) {
			if slices.Contains(clusterOptions, option) {
				if named = true; s.Cluster == "" || strings.TrimPrefix(v, s.ECSPrefix()+"cluster/") != s.Cluster {
					return policy.ScopeError("ECS cluster outside session scope")
				}
			} else if !s.ownARN(v) {
				return policy.ScopeError("ARN must match this session's account, region and ECS cluster")
			}
		}
	}
	if !named && !slices.Contains(accountWide, key) {
		return policy.UsageError("This session is limited to one ECS cluster. Add --cluster " + s.Cluster)
	}
	return nil
}

// ownARN accepts plain names, which AWS resolves inside the named cluster.
func (s Scope) ownARN(v string) bool {
	if !strings.Contains(v, "arn:") {
		return true
	}
	rest, ok := strings.CutPrefix(v, s.ECSPrefix())
	kind, name, _ := strings.Cut(rest, "/")
	if !ok || strings.Contains(rest, "arn:") {
		return false
	}
	return kind == "task-definition" || strings.HasPrefix(name, s.Cluster+"/")
}

func (s Scope) summaryCluster(call commands.Call) (string, error) {
	cluster := "default"
	for _, option := range call.Set() {
		if option != "cluster" {
			return "", policy.UsageError("aws ecs service-status takes only --cluster")
		}
		cluster = strings.TrimPrefix(call.Values(option)[0], s.ECSPrefix()+"cluster/")
	}
	if !SimpleID.MatchString(cluster) {
		return "", policy.UsageError("Invalid --cluster. Use its name or its ARN in this account and region")
	}
	return cluster, nil
}
