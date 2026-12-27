package proxy

import (
	"fmt"
	"io"

	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
)

func Changes(args []string, in io.Reader, out io.Writer) error {
	dir := ipc.ClientDir()
	if dir == "" || len(args) == 0 {
		return policy.UsageError(changes.ProposalHelp)
	}
	cmd := []string{"changes", args[0]}
	switch {
	case args[0] == "scope" && len(args) == 1:
	case args[0] == "status" && len(args) == 2 && changes.IDPattern.MatchString(args[1]):
		cmd = append(cmd, args[1])
	case args[0] == "propose" && len(args) == 1:
		raw, err := io.ReadAll(io.LimitReader(in, changes.MaxProposalBytes+1))
		if err != nil || len(raw) > changes.MaxProposalBytes {
			return changes.ErrProposal
		}
		cmd = append(cmd, string(raw))
	case args[0] == "review" || args[0] == "approve" || args[0] == "reject" || args[0] == "run" || args[0] == "rollback":
		return policy.Denied("Only the operator can review changes in a separate host terminal")
	default:
		return policy.UsageError(changes.ProposalHelp)
	}
	return SendRequest(dir, cmd, Presentation{}, out)
}

func Database(k database.Kind, args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return policy.UsageError(k.Usage())
	}
	if args[0] == "query" || args[0] == "scope" {
		dir := ipc.ClientDir()
		if dir == "" {
			return fmt.Errorf("Switch it on with permit access on %s and start a session with permit codex, claude or sh", k)
		}
		if len(args) != 1 {
			return policy.UsageError(fmt.Sprintf("Use permit %s scope or pipe SQL to permit %s query", k, k))
		}
		cmd := []string{string(k), args[0]}
		if args[0] == "query" {
			raw, err := io.ReadAll(io.LimitReader(in, database.MaxSQL+1))
			if err != nil || len(raw) > database.MaxSQL || len(raw) == 0 {
				return policy.UsageError("Expected 1–4096 bytes of SQL on stdin")
			}
			cmd = append(cmd, string(raw))
		}
		return SendRequest(dir, cmd, Presentation{}, out)
	}
	return policy.Denied("This session only permits database scope and query")
}
