package git

import (
	"errors"
	"regexp"
)

const MaxCommits = 100

var BundleName = regexp.MustCompile(`^bundle-[0-9]{1,20}$`)

var ErrGitUnconfirmed = errors.New("Push outcome unconfirmed. Do not push again until git fetch shows whether the remote branch moved")

type FetchReply struct {
	Branches map[string]string `json:"branches"`
	Bundle   string            `json:"bundle,omitempty"`
}

type PushReply struct {
	Branch  string `json:"branch"`
	Old     string `json:"old"`
	New     string `json:"new"`
	Commits int    `json:"commits"`
	Signed  bool   `json:"signed"`
	Changed bool   `json:"changed"`
	Bundle  string `json:"bundle,omitempty"`
}
