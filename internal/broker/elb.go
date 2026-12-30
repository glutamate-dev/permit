package broker

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/aws/mask"
	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/request"
)

var errLookup = errors.New("AWS did not return the exact resource. Check the name, account and region with a describe command")

// one accepts only a complete, unambiguous match.
func (i inspection) one(operation, flag, arn, list, key string) (map[string]any, error) {
	if arn == "" || strings.HasPrefix(arn, "-") {
		return nil, errLookup
	}
	obj, err := i.read("elbv2", operation, flag, arn)
	if err != nil {
		return nil, err
	}
	var rows []map[string]any
	if json.Unmarshal(obj[list], &rows) != nil || rows == nil || len(rows) > 1 {
		return nil, errLookup
	}
	if len(rows) == 0 {
		return nil, nil
	}
	if rows[0][key] != arn {
		return nil, errLookup
	}
	return rows[0], nil
}

// Only a readback of a deletion can treat a service's not-found error as
// success. Preserve the actual error for missing names during preflight.
func absent(obj map[string]any, err error, operation, code string) (bool, error) {
	var f *awscli.Failure
	if errors.As(err, &f) && !f.Unclear && f.Code == code && f.Operation == operation {
		return true, nil
	}
	return obj == nil && err == nil, err
}

type targetGroup struct {
	Name, Health, Configuration, Targets string
	Previous                             string
}

// Keep a private, masked copy of the described settings for irreversible
// deletions. The history and the agent's receipt never include this text.
func previous(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	clean, _, err := mask.Response(raw, nil)
	if err != nil {
		return ""
	}
	return string(clean)
}

func (i inspection) group(arn string) (targetGroup, error) {
	var g targetGroup
	obj, err := i.one("describe-target-groups", "--target-group-arns", arn, "TargetGroups", "TargetGroupArn")
	if err != nil {
		return g, err
	}
	if g.Name, _ = obj["TargetGroupName"].(string); g.Name == "" {
		return g, errLookup
	}
	// Removing a route in this set can legitimately detach the load balancer.
	delete(obj, "LoadBalancerArns")
	g.Configuration = fingerprint(obj)
	g.Previous = previous(obj)
	if g.Previous == "" {
		return g, errLookup
	}
	health, err := i.read("elbv2", "describe-target-health", "--target-group-arn", arn)
	if err != nil {
		return g, err
	}
	var targets []struct {
		Target       map[string]any
		TargetHealth struct{ State string }
	}
	if json.Unmarshal(health["TargetHealthDescriptions"], &targets) != nil || targets == nil {
		return g, errLookup
	}
	count := map[string]int{}
	var ids []string
	for _, t := range targets {
		if t.TargetHealth.State == "" {
			return g, errLookup
		}
		count[t.TargetHealth.State]++
		ids = append(ids, fingerprint(t))
	}
	slices.Sort(ids)
	g.Targets = fingerprint(ids)
	var labels []string
	for _, state := range slices.Sorted(maps.Keys(count)) {
		labels = append(labels, fmt.Sprintf("%d %s", count[state], state))
	}
	g.Health = strings.Join(labels, ", ")
	if len(targets) == 0 {
		g.Health = "no targets"
	}
	return g, nil
}

func (i inspection) deleteGroup(arn string) (prepared, error) {
	g, err := i.group(arn)
	if err != nil {
		return prepared{}, err
	}
	p := &request.Preview{Subject: "target group " + g.Name + " · " + g.Health, Before: fingerprint(g), After: "absent", Previous: g.Previous}
	return prepared{preview: p, confirm: func([]byte) (bool, error) {
		group, err := i.one("describe-target-groups", "--target-group-arns", arn, "TargetGroups", "TargetGroupArn")
		return absent(group, err, "DescribeTargetGroups", "TargetGroupNotFound")
	}}, nil
}

type weightedGroup struct {
	TargetGroupArn string
	Weight         *int `json:",omitempty"`
}

type forwarding struct {
	Type           string
	Order          int    `json:",omitempty"`
	TargetGroupArn string `json:",omitempty"`
	ForwardConfig  *struct {
		TargetGroups                []weightedGroup
		TargetGroupStickinessConfig *struct {
			Enabled         bool
			DurationSeconds int `json:",omitempty"`
		} `json:",omitempty"`
	} `json:",omitempty"`
}

// ELB can represent one destination as an ARN, as a group with weight one,
// or both. Compare those forms equally. Never reduce a chain of authentication
// and forwarding actions to just the weights.
type destinations struct {
	Weights    map[string]int
	Stickiness int
}

func forward(raw []byte) (destinations, bool) {
	var actions []forwarding
	var d destinations
	if bounded.DecodeJSON(raw, &actions) != nil || len(actions) != 1 || actions[0].Type != "forward" {
		return d, false
	}
	a := actions[0]
	d.Weights = map[string]int{}
	if cfg := a.ForwardConfig; cfg != nil {
		if a.TargetGroupArn != "" && (len(cfg.TargetGroups) != 1 || cfg.TargetGroups[0].TargetGroupArn != a.TargetGroupArn) {
			return d, false
		}
		for _, g := range cfg.TargetGroups {
			weight := 1
			if g.Weight != nil {
				weight = *g.Weight
			}
			if _, duplicate := d.Weights[g.TargetGroupArn]; duplicate || g.TargetGroupArn == "" || weight < 0 || weight > 999 {
				return d, false
			}
			d.Weights[g.TargetGroupArn] = weight
		}
		if stick := cfg.TargetGroupStickinessConfig; stick != nil && stick.Enabled {
			if stick.DurationSeconds <= 0 {
				return d, false
			}
			d.Stickiness = stick.DurationSeconds
		}
	} else if a.TargetGroupArn != "" {
		d.Weights[a.TargetGroupArn] = 1
	}
	total := 0
	for _, w := range d.Weights {
		total += w
	}
	return d, total > 0
}

func (d destinations) share(arn string) string {
	weight, ok := d.Weights[arn]
	if !ok {
		return ""
	}
	total := 0
	for _, w := range d.Weights {
		total += w
	}
	return fmt.Sprintf("%.4g%%", 100*float64(weight)/float64(total))
}

func (i inspection) traffic(before, after destinations) ([]string, error) {
	all := maps.Clone(before.Weights)
	maps.Copy(all, after.Weights)
	var lines []string
	for _, arn := range slices.Sorted(maps.Keys(all)) {
		g, err := i.group(arn)
		if err != nil {
			return nil, fmt.Errorf("target group %s. %w", mask.String(arn), err)
		}
		old, now := before.share(arn), after.share(arn)
		mark, weight := " ", old
		switch {
		case old == "":
			mark, weight = "+", now
		case now == "":
			mark = "-"
		case old != now:
			mark, weight = "~", old+" → "+now
		}
		lines = append(lines, fmt.Sprintf("%s %-32s %s · %s", mark, g.Name, weight, g.Health))
	}
	if before.Stickiness != after.Stickiness {
		lines = append(lines, fmt.Sprintf("~ stickiness (seconds) %d → %d", before.Stickiness, after.Stickiness))
	}
	return lines, nil
}

func routeLabel(rule map[string]any) string {
	var paths []string
	conditions, _ := rule["Conditions"].([]any)
	for _, item := range conditions {
		c, _ := item.(map[string]any)
		if c["Field"] != "path-pattern" {
			continue
		}
		values, _ := c["Values"].([]any)
		if len(values) == 0 {
			cfg, _ := c["PathPatternConfig"].(map[string]any)
			values, _ = cfg["Values"].([]any)
		}
		for _, v := range values {
			if path, ok := v.(string); ok {
				paths = append(paths, mask.String(path))
			}
		}
	}
	if len(paths) == 0 {
		return "listener rule"
	}
	return "route " + strings.Join(paths, ", ")
}

// route checks the exact rule or listener even for edits outside the small
// set of actions whose effect we can compare and reverse.
func (i inspection) route(args []string) (prepared, error) {
	flag, field, actions := "--rule-arn", "Actions", "--actions"
	list, arnKey := "Rules", "RuleArn"
	if args[1] == "modify-listener" {
		flag, field, actions = "--listener-arn", "DefaultActions", "--default-actions"
		list, arnKey = "Listeners", "ListenerArn"
	}
	arn := option(args, flag)
	load := func() (map[string]any, error) {
		return i.one("describe-"+strings.ToLower(list), flag+"s", arn, list, arnKey)
	}
	obj, err := load()
	if err != nil {
		return prepared{}, err
	}
	if obj == nil {
		return prepared{}, errLookup
	}
	label := routeLabel(obj)
	if list == "Listeners" {
		label = "default route"
	} else if obj["IsDefault"] == true {
		return prepared{}, policy.UsageError("This is a default rule. Use aws elbv2 modify-listener for its default actions")
	}
	raw, _ := json.Marshal(obj[field])
	before, simple := forward(raw)
	if args[1] == "delete-rule" {
		p := &request.Preview{Subject: label, Before: fingerprint(obj), After: "absent", Previous: previous(obj)}
		if p.Previous == "" {
			return prepared{}, errLookup
		}
		if simple {
			if p.Lines, err = i.traffic(before, destinations{}); err != nil {
				return prepared{}, err
			}
		}
		return prepared{preview: p, confirm: func([]byte) (bool, error) {
			current, err := load()
			return absent(current, err, "DescribeRules", "RuleNotFound")
		}}, nil
	}
	next := option(args, actions)
	if next == "" {
		return prepared{}, nil
	}
	// A shorthand for the common single-destination action.
	if direct, ok := strings.CutPrefix(next, "Type=forward,TargetGroupArn="); ok && !strings.Contains(direct, ",") {
		encoded, _ := json.Marshal([]forwarding{{Type: "forward", TargetGroupArn: direct}})
		next = string(encoded)
	}
	if !strings.HasPrefix(strings.TrimSpace(next), "[") {
		return prepared{}, policy.UsageError("Pass " + actions + " as one JSON array so Permit can check its target groups")
	}
	after, ok := forward([]byte(next))
	if !ok {
		if strings.Contains(next, "TargetGroupArn") && simple {
			return prepared{}, policy.UsageError("Check the forwarding action, target groups and weights. Pass one complete JSON array")
		}
		return prepared{}, nil
	}
	if !simple {
		// In particular, replacing an authentication chain must be reviewed
		// as the complete command, not presented as a simple traffic shift.
		for arn := range after.Weights {
			if _, err := i.group(arn); err != nil {
				return prepared{}, err
			}
		}
		return prepared{}, nil
	}
	lines, err := i.traffic(before, after)
	if err != nil {
		return prepared{}, err
	}
	// Additional options also change the rule. Show the exact command and
	// do not claim to verify or undo a partial description of it.
	if len(args) != 4 && (len(args) != 5 || !slices.Contains(args, actions)) {
		return prepared{}, nil
	}
	state := func(resource map[string]any, dest destinations) string {
		copy := maps.Clone(resource)
		copy[field] = dest
		return fingerprint(copy)
	}
	p := &request.Preview{Subject: label, Lines: lines, Before: state(obj, before), After: state(obj, after), Previous: previous(obj[field])}
	if p.Before != p.After {
		p.Undo = []string{"elbv2", args[1], flag + "=" + arn, actions, string(raw)}
	}
	return prepared{preview: p, confirm: func([]byte) (bool, error) {
		current, err := load()
		if err != nil || current == nil {
			return false, err
		}
		seen, _ := json.Marshal(current[field])
		got, ok := forward(seen)
		return ok && state(current, got) == p.After, nil
	}}, nil
}
