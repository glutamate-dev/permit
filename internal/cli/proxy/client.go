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

// Help describes the reads that the rules allow, or all of them without
// rules. It has three levels: the services, one service and one command.
func Help(rules *policy.Snapshot, args []string, w io.Writer) error {
	s := aws.Scope{Cluster: "*"}
	if rules != nil {
		scope := rules.ScopeOf("aws")
		s = aws.Scope{Cluster: aws.LabelCluster(scope.Cluster)}.Without(rules.Excluded)
		if !slices.ContainsFunc(rules.Rules, func(r policy.Rule) bool { return strings.HasPrefix(r.ID, "aws.") }) {
			return policy.Denied("AWS access is switched off for this checkout. Only the operator can enable it with permit access")
		}
	}
	if len(args) == 3 {
		r, d := s.Preview(args[:2])
		if err := d.ErrorValue(); err != nil {
			return err
		}
		fmt.Fprintln(w, "aws "+aws.Syntax(r)+"\n"+d.Reason)
		if strings.HasPrefix(r, "ecs ") && s.Cluster != "*" {
			fmt.Fprintln(w, "ECS scope · "+aws.ClusterLabel(s.Cluster))
		}
		return nil
	}
	if len(args) == 2 {
		reads := s.ServiceReads(args[0])
		if len(reads) == 0 {
			return policy.UsageError("No permitted reads for this service. Check its name with aws help")
		}
		_, err := fmt.Fprintln(w, "Reads · run aws SERVICE OPERATION help for the options\naws "+strings.Join(reads, "\naws "))
		return err
	}
	var services []string
	for _, name := range commands.Services() {
		if len(s.ServiceReads(name)) > 0 {
			services = append(services, name)
		}
	}
	slices.Sort(services)
	fmt.Fprintln(w, "Every AWS command that only reads settings or status, with recognized secrets masked.")
	fmt.Fprintln(w, "Up to 1000 items by default · --query EXPRESSION and --output json|text are applied after masking")
	fmt.Fprintln(w, "Permit's own · aws "+aws.Syntax(aws.SummaryKey))
	_, err := fmt.Fprintln(w, "List reads with aws SERVICE help · "+strings.Join(services, " "))
	return err
}
