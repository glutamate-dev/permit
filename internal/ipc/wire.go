package ipc

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/policy"
)

// File transport works with network-disabled agent sandboxes. Requests are
// published by rename in a private, per-launch directory outside the checkout.
// The broker never follows a client-provided path or overwrites existing data.
type Request struct {
	Args []string
	Sent time.Time
}

type Reply struct {
	Data    json.RawMessage
	Error   string
	Problem *policy.Problem  `json:",omitempty"`
	Notices []changes.Notice `json:",omitempty"`
	// AccessChanged tells the agent to look at the current rules again.
	AccessChanged bool `json:",omitempty"`
}

var RequestName = regexp.MustCompile(`^request-[0-9]+\.json$`)

var ErrUnavailable = errors.New("Permit session unavailable. Start a fresh session")

// The client can write in the exchange directory. Accept one response
// shape and never relay control sequences in an error or problem hint.
func (r Reply) valid() bool {
	hasData := len(r.Data) > 0 && !bytes.Equal(r.Data, []byte("null"))
	if r.Error == "" && r.Problem == nil {
		return hasData
	}
	if hasData || !safeMessage(r.Error) {
		return false
	}
	if r.Problem == nil {
		return true
	}
	switch r.Problem.Code {
	case "scope", "policy", "usage", "failed":
		return r.Problem.Hint != "" && safeMessage(r.Problem.Hint)
	}
	return false
}

func safeMessage(s string) bool {
	return len(s) <= 8192 && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}
