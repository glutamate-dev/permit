package aws

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/aws/mask"
	"github.com/glutamate-dev/permit/internal/policy"
)

const (
	// AllReads permits every catalogued read and masks secrets. The narrower
	// presets select fields instead.
	AllReads = "aws-reads"
	// ReadsID is the one rule behind it.
	ReadsID = "aws.reads"

	maxItems  = 1000
	maxMasked = 50
)

func readsRef() policy.Ref { return policy.Builtin(ReadsID, 1) }

// The catalog digest makes a changed set of reads visible in a rules diff.
func (s Scope) readsRule() policy.Rule {
	limits := []string{"verified identity", "approved region", "up to 1000 items unless max-items is specified",
		"no waiters, stored content, credentials or changes", "commands of " + commands.Version() + " catalog " + commands.Digest()}
	if s.Cluster != "*" {
		limits = append(limits, "ECS commands keep their own rules and cluster limit")
	}
	return policy.Rule{Ref: readsRef(), Action: "aws reads", Group: true, Effect: policy.Allow, Capability: "aws.reads",
		Requires: []string{"the IAM read action of each command"}, Limits: limits,
		Fields:  []string{"the full response with recognized secrets masked"},
		Example: "aws rds describe-db-snapshots --max-items 20", Blocked: "aws rds describe-db-snapshots --endpoint-url https://example.com"}
}

// readID names one catalogued read for an exclusion.
func readID(words []string) (string, bool) {
	c, n := commands.Lookup(words)
	return "aws." + strings.ReplaceAll(c.Name, " ", "."), c.Class == commands.Read && n == 2 && c.Label != '-'
}

func excludable(id string) bool {
	key, ok := strings.CutPrefix(id, "aws.")
	if !ok {
		return false
	}
	words := strings.SplitN(key, ".", 2)
	op, known := Lookup(strings.Join(words, " "))
	if known {
		return op.Ref().ID == id
	}
	name, read := readID(words)
	return id == ReadsID || read && name == id
}

// catalogued handles a request under the widest preset. It leaves anything
// with a narrower rule of its own to Evaluate: the identity, the ECS summary
// and all ECS commands while the operator limits the cluster.
func (s Scope) catalogued(args []string) (call commands.Call, handled bool, err error) {
	i := OperationIndex(args)
	if s.PresetName() != AllReads || s.ValidateLocal() != nil || slices.Contains(s.exclusions(), ReadsID) || i < 0 || i+2 > len(args) {
		return call, false, nil
	}
	service, key := args[i], args[i]+" "+args[i+1]
	if key == "sts get-caller-identity" || key == SummaryKey || service == "ecs" && s.Cluster != "*" {
		return call, false, nil
	}
	command, n := commands.Lookup(args[i:])
	if command.Class != commands.Read {
		return call, false, nil
	}
	id, ok := readID(args[i:])
	switch {
	case strings.Contains(command.Name, " wait "):
		return call, true, policy.Denied("Permit does not run waiters. Repeat the matching describe command instead")
	case command.Name == "s3 ls":
		return call, true, policy.Denied("Use aws s3api list-buckets or aws s3api list-objects-v2 instead of aws s3 ls")
	case !ok || n != 2:
		return call, true, policy.Denied("aws " + command.Name + " exists only in the AWS CLI. Use the service operations behind it")
	case slices.Contains(s.exclusions(), id):
		return call, true, policy.ScopeError("This read is explicitly disabled by the operator")
	}
	if call, err = commands.Parse(args, s.Region); err != nil {
		return call, true, err
	}
	call.Bound(maxItems)
	return call, true, nil
}

// Masked returns the full response without recognized secrets. Nothing from it
// may enter history.
func (r Read) Masked(data []byte) ([]byte, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return []byte("{}"), nil // some reads answer only with success
	}
	clean, hidden, err := mask.Response(data, r.Masks)
	if err != nil {
		return nil, err
	}
	var result map[string]json.RawMessage
	if json.Unmarshal(clean, &result) != nil || result == nil {
		return nil, errors.New("invalid AWS response")
	}
	if len(hidden) > 0 {
		if len(hidden) > maxMasked {
			hidden = append(hidden[:maxMasked:maxMasked], "and more")
		}
		if result["_permitMasked"], err = json.Marshal(hidden); err != nil {
			return nil, err
		}
	}
	for _, key := range nextPage {
		switch string(result[key]) {
		case "", "null", `""`, "false":
		default:
			result["_permitTruncated"] = json.RawMessage("true")
		}
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(result); err != nil {
		return nil, err
	}
	return bytes.TrimSpace(out.Bytes()), nil
}
