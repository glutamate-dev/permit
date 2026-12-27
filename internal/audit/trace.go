package audit

import (
	"bufio"
	"crypto/rand"
	"errors"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/git"
	"github.com/glutamate-dev/permit/internal/policy"
)

// One bounded JSON line per append. Large lists are split into resource
// records. No record type has a field for argv, SQL, diagnostics or results.
const Schema = 1
const maxLine = 64 << 10
const chunkSize = 64

var operationName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*( [a-z0-9.-]+)?$`)

type Event struct {
	Schema        int               `json:"schema"`
	At            time.Time         `json:"at"`
	Kind          string            `json:"kind"`
	Session       *SessionInfo      `json:"session,omitempty"`
	Access        *Effective        `json:"access,omitempty"` // replaces the rules in force
	Request       string            `json:"request,omitempty"`
	Decision      *policy.Decision  `json:"decision,omitempty"`
	Call          int               `json:"call,omitempty"`
	Operation     string            `json:"operation,omitempty"`
	Resources     []policy.Resource `json:"resources,omitempty"`
	Status        string            `json:"status,omitempty"`
	Partial       bool              `json:"partial,omitempty"`
	Services      int               `json:"services,omitempty"`
	Change        *changes.Event    `json:"change,omitempty"`
	ChangeID      string            `json:"changeId,omitempty"`
	ChangeRequest string            `json:"changeRequest,omitempty"` // request that created the change set
	Git           *Git              `json:"git,omitempty"`
}

type Effective struct {
	Digest   string       `json:"digest"`
	Scope    policy.Scope `json:"scope"`
	Rules    []policy.Ref `json:"rules"`
	Excluded []string     `json:"excluded,omitempty"`

	Scopes map[string]policy.Scope `json:"scopes,omitempty"`
}

func Evidence(s policy.Snapshot) *Effective {
	e := &Effective{Digest: s.Digest(), Scope: s.Scope, Excluded: slices.Clone(s.Excluded), Scopes: maps.Clone(s.Scopes)}
	for _, r := range s.Rules {
		e.Rules = append(e.Rules, r.Ref)
	}
	return e
}

func (e *Effective) clone() *Effective {
	if e == nil {
		return nil
	}
	copy := *e
	copy.Rules = slices.Clone(e.Rules)
	copy.Excluded = slices.Clone(e.Excluded)
	copy.Scopes = maps.Clone(e.Scopes)
	return &copy
}

func (e *Effective) valid() bool {
	if e == nil || !policy.DigestPattern.MatchString(e.Digest) || len(e.Rules) > 512 ||
		!e.Scope.Valid() || e.Scope.Source != "session" || !policy.ValidScopes(e.Scopes, "session") {
		return false
	}
	for i, ref := range e.Rules {
		if !ref.Valid() || i > 0 && e.Rules[i-1].ID >= ref.ID || slices.Contains(e.Excluded, ref.ID) {
			return false
		}
	}
	for i, id := range e.Excluded {
		if !policy.Builtin(id, 1).Valid() || i > 0 && e.Excluded[i-1] >= id {
			return false
		}
	}
	return true
}

// A recorded authorization must be traceable to the snapshot in force.
// Denials may refer to a rule outside the grant or to an invalid request.
func (e *Effective) matches(d policy.Decision) bool {
	if e == nil || e.Digest != d.PolicyDigest {
		return false
	}
	if d.Effect == policy.Deny || d.Effect == policy.Invalid {
		return true
	}
	if !slices.Contains(e.Rules, d.Ref) {
		return false
	}
	for _, s := range d.Strategies {
		if !slices.Contains(e.Rules, s) {
			return false
		}
	}
	return true
}

func (e Event) valid() bool {
	if e.Schema != Schema || e.At.IsZero() {
		return false
	}
	if (e.Session != nil) != (e.Kind == "start") || (e.Access != nil) != (e.Kind == "access") || (e.Decision != nil) != (e.Kind == "decision") ||
		(e.Change != nil) != (e.Kind == "change") || (e.Git != nil || e.Partial || e.Services != 0 || e.ChangeID != "" || e.ChangeRequest != "") && e.Kind != "outcome" ||
		(e.Call != 0 || e.Operation != "") && e.Kind != "operation" && e.Kind != "result" ||
		e.Status != "" && e.Kind != "outcome" && e.Kind != "result" ||
		len(e.Resources) > 0 && e.Kind != "requested" && e.Kind != "returned" && e.Kind != "operation" {
		return false
	}
	switch e.Kind {
	case "start":
		return e.Request == "" && e.Session.valid() && e.Session.Effective.valid()
	case "access":
		return e.Request == "" && e.Access.valid()
	case "end", "error":
		return e.Request == ""
	}
	if !policy.RequestID.MatchString(e.Request) {
		return false
	}
	if len(e.Resources) > chunkSize || slices.ContainsFunc(e.Resources, func(r policy.Resource) bool { return !r.Valid() }) {
		return false
	}
	switch e.Kind {
	case "decision":
		return e.Decision.Valid() && operationName.MatchString(e.Decision.Action)
	case "requested", "returned":
		return len(e.Resources) > 0
	case "operation", "result":
		return e.Call > 0 && len(e.Operation) <= 128 && operationName.MatchString(e.Operation) &&
			(e.Kind == "operation" && e.Status == "" || e.Kind == "result" && slices.Contains([]string{"ok", "failed", "unconfirmed"}, e.Status))
	case "outcome":
		return e.validOutcome()
	case "change":
		return e.Change.Valid()
	}
	return false
}

func (e Event) validOutcome() bool {
	if e.ChangeID != "" || e.ChangeRequest != "" {
		if !changes.IDPattern.MatchString(e.ChangeID) || !policy.RequestID.MatchString(e.ChangeRequest) ||
			e.Git != nil || e.Partial || e.Services != 0 {
			return false
		}
		if e.Status == "submitted" {
			return e.Request == e.ChangeRequest
		}
		return e.Request != e.ChangeRequest && (e.Status == "existing" || e.Status == "ok")
	}
	return e.Services >= 0 && e.Services <= 1000 && (e.Git == nil || e.Git.valid() && e.Status == "ok") &&
		slices.Contains([]string{"ok", "unchanged", "failed", "unconfirmed"}, e.Status)
}

// Walk is the only decoder of recorded events. It uses versioned evidence,
// independent of which rules are installed when the file is opened.
func Walk(r io.Reader, visit func(Event) error) error {
	return walk(r, func(e Event, _ int64) error { return visit(e) })
}

func walk(r io.Reader, visit func(Event, int64) error) error {
	lines := bufio.NewReaderSize(r, maxLine)
	for {
		line, err := lines.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 {
			return nil
		}
		// A partial append, even one missing only the separator, cannot
		// safely be followed by another record during recovery.
		var ev Event
		if err != nil || len(line) >= maxLine || bounded.DecodeJSON(line, &ev) != nil || !ev.valid() {
			return ErrHistory
		}
		if err := visit(ev, int64(len(line))); err != nil {
			return err
		}
	}
}

type Trace struct {
	ID, Action string
	policy     string
	journal    *Journal
	calls      int
}

// Authorize records a change to the operator's permissions before any
// decision that relies on it. It reports whether the rules changed.
func (j *Journal) Authorize(s policy.Snapshot) (bool, error) {
	if j == nil || j.effective == nil {
		return false, ErrHistory
	}
	if j.effective.Digest == s.Digest() {
		return false, nil
	}
	next := Evidence(s)
	if err := j.Append(Event{Kind: "access", Access: next}); err != nil {
		return false, err
	}
	j.effective, j.changed = next, true
	return true, nil
}

// TakeAccessChange reports a change once, with the next reply.
func (j *Journal) TakeAccessChange() bool {
	if j == nil || !j.changed {
		return false
	}
	j.changed = false
	return true
}

// PolicyDigest identifies the rules this request was decided under.
func (t *Trace) PolicyDigest() string { return t.policy }

// Begin synchronizes the broker decision before any provider I/O.
func (j *Journal) Begin(d policy.Decision, names []policy.Resource) (*Trace, error) {
	if j == nil || j.effective == nil {
		return nil, ErrHistory
	}
	if d.PolicyDigest == "" {
		d.PolicyDigest = j.effective.Digest
	}
	if !j.effective.matches(d) {
		return nil, ErrHistory
	}
	t := &Trace{policy: d.PolicyDigest, Action: d.Action, ID: "rq-" + strings.ToLower(rand.Text()[:20]), journal: j}
	if err := j.Append(Event{Kind: "decision", Request: t.ID, Decision: &d}); err != nil {
		return nil, err
	}
	if err := d.ErrorValue(); err != nil {
		return nil, err
	}
	if err := t.resources("requested", names); err != nil {
		return nil, err
	}
	return t, nil
}

func (t *Trace) resources(kind string, names []policy.Resource) error {
	for chunk := range slices.Chunk(names, chunkSize) {
		if err := t.journal.Append(Event{Kind: kind, Request: t.ID, Resources: chunk}); err != nil {
			return err
		}
	}
	return nil
}

// Call records a bounded host invocation and its outcome. Neither the work
// function's input nor its output is available to the evidence writer.
func (t *Trace) Call(name string, work func() error, targets ...policy.Resource) error {
	t.calls++
	ev := Event{Kind: "operation", Request: t.ID, Operation: name, Call: t.calls, Resources: targets}
	if err := t.journal.Append(ev); err != nil {
		return err
	}
	err := work()
	ev.Kind, ev.Status, ev.Resources = "result", Result(err), nil
	if recordErr := t.journal.Append(ev); recordErr != nil {
		return recordErr
	}
	return err
}

func Result(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, git.ErrGitUnconfirmed), errors.Is(err, changes.ErrUnconfirmed):
		return "unconfirmed"
	default:
		return "failed"
	}
}

type Outcome struct {
	Status        string
	Returned      []policy.Resource
	Services      int
	Partial       bool
	Git           *Git
	ChangeID      string
	ChangeRequest string
}

func (t *Trace) Finish(out Outcome) error {
	if err := t.resources("returned", out.Returned); err != nil {
		return err
	}
	return t.journal.Append(Event{Kind: "outcome", Request: t.ID, Status: out.Status, Partial: out.Partial,
		Services: out.Services, Git: out.Git, ChangeID: out.ChangeID, ChangeRequest: out.ChangeRequest})
}
