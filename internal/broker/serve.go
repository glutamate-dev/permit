package broker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
)

// The host chooses one handler at launch. No request can change its grants.
type requestHandler func([]string, *audit.Journal) ([]byte, error)

func (handle requestHandler) serve(ctx context.Context, dir *os.Root, log io.Writer, j *audit.Journal) {
	handle.server(log, j).Serve(ctx, dir)
}

func (handle requestHandler) server(log io.Writer, j *audit.Journal) ipc.Handler {
	return func(args []string) ipc.Reply {
		var res ipc.Reply
		data, err := handle(args, j)
		if err != nil {
			res.Error = err.Error()
			errors.As(err, &res.Problem)
		} else {
			res = ipc.Reply{Data: data}
		}
		if args[0] == "explain" || args[0] == "rules" {
			return res
		}
		action := access.ActionName(args)
		res.Notices, res.AccessChanged = j.TakeNotices(args), j.TakeAccessChange()
		status := "ok"
		if err != nil {
			status = "failed"
			if policy.Code(err) == "usage" {
				status = "invalid"
			} else if errors.Is(err, policy.ErrDenied) {
				status = "denied"
			}
		}
		fmt.Fprintf(log, "Permit %s %s · %s\n", time.Now().UTC().Format(time.RFC3339), action, status)
		return res
	}
}
