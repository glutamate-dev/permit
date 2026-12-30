package proxy

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
)

func AWSHelpRequest(args []string) bool {
	return len(args) == 0 || len(args) <= 3 && (args[len(args)-1] == "help" || args[len(args)-1] == "--help")
}

func Client(dir string, args []string, w io.Writer) error {
	if AWSHelpRequest(args) {
		if dir == "" {
			return Help(nil, args, w)
		}
		rules, err := SessionRules(dir)
		if err != nil {
			return err
		}
		return Help(&rules, args, w)
	}
	if !filepath.IsAbs(dir) {
		return ipc.ErrUnavailable
	}
	cmd, format, err := ParseOutput(args)
	if err != nil {
		return err
	}
	return SendRequest(dir, append([]string{"aws"}, cmd...), format, w)
}

// SessionReply asks the broker for metadata about the session. It is never
// recorded and cannot carry notices.
func SessionReply(dir string, args []string, out any) error {
	reply, err := ipc.Exchange(dir, args)
	if err != nil {
		return err
	}
	if reply.Problem != nil {
		return reply.Problem
	}
	if reply.Error != "" || len(reply.Notices) != 0 || reply.AccessChanged || bounded.DecodeJSON(reply.Data, out) != nil {
		return ipc.ErrUnavailable
	}
	return nil
}

// SessionRules returns the permissions in force right now.
func SessionRules(dir string) (policy.Snapshot, error) {
	var s policy.Snapshot
	if err := SessionReply(dir, []string{"rules"}, &s); err != nil {
		return policy.Snapshot{}, err
	}
	if !ValidRules(s) {
		return policy.Snapshot{}, ipc.ErrUnavailable
	}
	return s, nil
}

// ValidRules accepts session snapshots without host identity details.
func ValidRules(s policy.Snapshot) bool {
	for _, scope := range s.Scopes {
		if scope.Account != "" || scope.RolePinned {
			return false
		}
	}
	return s.Scope.Source == "session" && s.Scope.Account == "" && !s.Scope.RolePinned && s.Valid()
}

func SendRequest(dir string, cmd []string, format Presentation, w io.Writer) error {
	res, err := ipc.Exchange(dir, cmd)
	if err != nil {
		return err
	}
	for _, notice := range res.Notices {
		notice.Print(os.Stderr)
	}
	if res.AccessChanged {
		fmt.Fprintln(os.Stderr, "Permit · The operator changed access. Run permit rules to see the current permissions")
	}
	if res.Problem != nil {
		return res.Problem
	}
	if res.Error != "" {
		return errors.New(res.Error)
	}
	return format.Print(res.Data, w, os.Stderr)
}

// cataloguedHelp serves "aws SERVICE help" and "aws SERVICE OPERATION help"
// when the operator allows every read.
func cataloguedHelp(args []string, w io.Writer) error {
	if len(args) == 3 {
		c, n := commands.Lookup(args[:2])
		if n != 2 || c.Class != commands.Read {
			return policy.Denied("aws " + c.Name + " " + c.Class.Meaning() + ". This session only reads")
		}
		_, err := fmt.Fprintln(w, "aws "+c.Syntax()+"\nReturns the full response with recognized secrets masked")
		return err
	}
	names := commands.Reads(args[0])
	if len(names) == 0 {
		return policy.UsageError("Permit knows no reads for this service. Check its name")
	}
	_, err := fmt.Fprintln(w, "Reads · run aws SERVICE OPERATION help for the options\naws "+strings.Join(names, "\naws "))
	return err
}

// Help describes the reads that the rules allow, or all of them without rules.
func Help(rules *policy.Snapshot, args []string, w io.Writer) error {
	// A shell outside a session gets the full catalog.
	cluster := "*"
	reads := aws.Scope{Cluster: cluster, Preset: aws.Metadata}.Reads()
	hasScope := rules != nil
	if hasScope {
		cluster = aws.LabelCluster(rules.ScopeOf("aws").Cluster)
		reads = aws.Scope{Cluster: cluster, Preset: aws.Metadata}.Reads()
		for key := range reads {
			if !slices.ContainsFunc(rules.Rules, func(r policy.Rule) bool { return strings.HasPrefix(r.ID, "aws.") && r.Action == key }) {
				delete(reads, key)
			}
		}
		if slices.ContainsFunc(rules.Rules, func(r policy.Rule) bool { return r.ID == aws.ReadsID }) && len(args) > 1 &&
			!(args[0] == "ecs" && cluster != "*") {
			return cataloguedHelp(args, w)
		}
		if len(reads) == 0 {
			return policy.Denied("AWS access is switched off for this checkout. Only the operator can enable it with permit access")
		}
	}
	if len(args) == 3 {
		key := args[0] + " " + args[1]
		op, ok := reads[key]
		if !ok {
			return policy.ErrDenied
		}
		fmt.Fprintln(w, "aws "+aws.Syntax(key, op)+"\nSelected fields · "+strings.Join(op.Fields, " "))
		if strings.HasPrefix(key, "ecs ") && op.NeedsCluster() {
			fmt.Fprintln(w, "Use a cluster name or matching ARN.")
			if hasScope {
				fmt.Fprintln(w, "ECS scope · "+aws.ClusterLabel(cluster))
				if op.Options[0].Name == "cluster" && op.Options[0].Optional {
					fmt.Fprintln(w, "Omit --cluster to use the default cluster.")
				}
			} else {
				fmt.Fprintln(w, "Scope unavailable. A pinned session can require --cluster.")
			}
			if key == "ecs describe-services" {
				fmt.Fprintln(w, "Use 1–10 service names or matching cluster-qualified service ARNs.")
			}
		}
		return nil
	}
	var lines []string
	for key, op := range reads {
		if len(args) < 2 || strings.HasPrefix(key, args[0]+" ") {
			lines = append(lines, aws.Syntax(key, op))
		}
	}
	if len(lines) == 0 {
		return policy.ErrDenied
	}
	slices.Sort(lines)
	fmt.Fprintln(w, "Permit metadata reads · one value per option except --services (1–10) · first page by default · --max-items 1..1000 where shown")
	fmt.Fprintln(w, "Local formatting · --query EXPRESSION · --output json|text · applied after filtering")
	fmt.Fprintln(w, strings.Join(lines, "\n"))
	return nil
}
