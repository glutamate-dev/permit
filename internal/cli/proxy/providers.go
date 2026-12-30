package proxy

import (
	"io"

	"github.com/glutamate-dev/permit/internal/changes"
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
