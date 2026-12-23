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
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
)

func AWSHelpRequest(args []string) bool {
	return len(args) == 0 || len(args) <= 3 && (args[len(args)-1] == "help" || args[len(args)-1] == "--help")
}

func Client(dir string, args []string, w io.Writer) error {
	if AWSHelpRequest(args) {
		return clientHelp(dir, args, w)
	}
	if !filepath.IsAbs(dir) {
		return ipc.ErrUnavailable
	}
	cmd, format, err := ParseOutput(args)
	if err != nil {
		return err
	}
	return SendRequest(dir, cmd, format, w)
}

func SendRequest(dir string, cmd []string, format Presentation, w io.Writer) error {
	res, err := ipc.Exchange(dir, cmd)
	if err != nil {
		return err
	}
	for _, notice := range res.Notices {
		notice.Print(os.Stderr)
	}
	if res.Problem != nil {
		return res.Problem
	}
	if res.Error != "" {
		return errors.New(res.Error)
	}
	return format.Print(res.Data, w, os.Stderr)
}

func clientHelp(dir string, args []string, w io.Writer) error {
	// These environment hints only affect help. Clean shells get the full catalog.
	cluster := "*"
	hasScope := dir != "" && os.Getenv("PERMIT_SESSION") == dir
	if hasScope {
		if mode := os.Getenv("PERMIT_MODE"); mode == "redshift" || mode == "mysql" || mode == "kubectl" || mode == "git" {
			return policy.Denied("Scoped session. Run permit " + mode + " help")
		}
		cluster = os.Getenv("PERMIT_ECS_CLUSTER")
		if cluster != "" && cluster != "*" && !aws.SimpleID.MatchString(cluster) {
			return policy.ErrDenied
		}
	}
	preset := os.Getenv("PERMIT_PRESET")
	if preset == "" {
		preset = aws.Metadata
	}
	reads := (aws.Scope{Cluster: cluster, Preset: preset, Deny: os.Getenv("PERMIT_DENY")}).Reads()
	if hasScope && os.Getenv("PERMIT_MODE") == "changes" {
		if cluster == "" {
			return policy.Denied("No ECS scope. Use permit changes scope")
		}
		for key := range reads {
			if !aws.ChangeRead(key) {
				delete(reads, key)
			}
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
