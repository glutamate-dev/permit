package policy

import "regexp"

var GrantName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)

var DigestPattern = regexp.MustCompile("^[a-f0-9]{64}$")

var Launchers = []string{"codex", "claude", "sh"}

var JournalName = regexp.MustCompile(`^session-[0-9]+\.jsonl$`)

var RequestID = regexp.MustCompile(`^rq-[a-z2-7]{20}$`)
