package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// A proposal is data, never a shell program or an argv for a host tool.
// One line per target means one forward update and at most one matching
// restoration per attempt. Only the broker can construct a restoration.
const maxChangeSteps = 8
const maxProposalBytes = 6000

const proposalHelp = `Inside a changes session
  permit changes scope
  permit changes propose     Read 1–8 lines from stdin, in application order
  permit changes status ID

One line per target, with no shell quoting, flags or comments
  kube DEPLOYMENT [replicas=N] [image:CONTAINER=IMAGE | restart]
  ecs SERVICE [desired=N] [task=FAMILY:REVISION | restart]

Use at least one change per line. Counts are 0–100. Use the same image
repository with a version tag or sha256 digest, or the same task family with
an explicit revision. Zero stops every replica or task and needs separate
host confirmation.
Proposing never approves a write. Report the returned ID to the operator,
continue other work and check status later. Wait for readiness checks and
any automatic rollback. Report failures and uncertain results. Never retry
a write. Only the operator can start manual recovery.`

var (
	errProposal      = usageError("Invalid change set. Run permit changes help for the line format and limits")
	errChangeState   = errors.New("Cannot verify target state. Check access, resource identity and deployment type")
	errDrift         = errors.New("Target state changed. Review a new proposal")
	errNoEffect      = usageError("Proposal includes an unchanged count or version. Omit unchanged fields")
	errUnconfirmed   = errors.New("Write outcome unconfirmed. Verify live state before any further changes")
	errWriteRejected = errors.New("Provider rejected the write")
	taskVersion      = regexp.MustCompile(`^([a-zA-Z0-9_][a-zA-Z0-9_-]{0,254}):[1-9][0-9]{0,8}$`)
	imageName        = regexp.MustCompile(`^((?:[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]{1,5})?/)?[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*)(?::([a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}))?(?:@(sha256:[0-9a-f]{64}))?$`)
)

type changeSpec struct {
	Platform  string `json:"platform"`
	Name      string `json:"name"`
	Count     *int   `json:"count,omitempty"`
	Restart   bool   `json:"restart,omitempty"`
	Container string `json:"container,omitempty"`
	Version   string `json:"version,omitempty"`
}

func (s changeSpec) target() string { return s.Platform + " " + s.Name }

func (s changeSpec) valid() bool {
	if s.Count == nil && !s.Restart && s.Version == "" || s.Restart && s.Version != "" ||
		s.Count != nil && (*s.Count < 0 || *s.Count > 100) {
		return false
	}
	switch s.Platform {
	case "kube":
		if !kubeName(s.Name) {
			return false
		}
		if s.Version == "" {
			return s.Container == ""
		}
		img := imageParts(s.Version)
		return kubeLabel.MatchString(s.Container) && img != nil && (img[3] != "" || img[2] != "" && img[2] != "latest")
	case "ecs":
		return simpleID.MatchString(s.Name) && s.Container == "" && (s.Version == "" || taskVersion.MatchString(s.Version))
	}
	return false
}

func imageParts(value string) []string {
	if len(value) > 512 {
		return nil
	}
	return imageName.FindStringSubmatch(value)
}

func parseProposal(raw string) ([]changeSpec, error) {
	if len(raw) == 0 || len(raw) > maxProposalBytes {
		return nil, errProposal
	}
	for _, ch := range raw {
		if ch != '\n' && ch != '\t' && ch != '\r' && (ch < 32 || ch > 126) {
			return nil, errProposal
		}
	}
	var specs []changeSpec
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 3 || len(f) > 4 || len(specs) >= maxChangeSteps {
			return nil, errProposal
		}
		s := changeSpec{Platform: f[0], Name: f[1]}
		for _, option := range f[2:] {
			k, v, hasValue := strings.Cut(option, "=")
			switch {
			case option == "restart" && !s.Restart:
				s.Restart = true
			case (k == "replicas" && s.Platform == "kube" || k == "desired" && s.Platform == "ecs") && s.Count == nil:
				n, err := strconv.Atoi(v)
				if err != nil || strconv.Itoa(n) != v {
					return nil, errProposal
				}
				s.Count = &n
			case strings.HasPrefix(k, "image:") && s.Platform == "kube" && s.Version == "" && hasValue && v != "":
				s.Container, s.Version = strings.TrimPrefix(k, "image:"), v
			case k == "task" && s.Platform == "ecs" && s.Version == "" && hasValue && v != "":
				s.Version = v
			default:
				return nil, errProposal
			}
		}
		if !s.valid() || seen[s.target()] {
			return nil, errProposal
		}
		seen[s.target()] = true
		specs = append(specs, s)
	}
	if len(specs) == 0 {
		return nil, errProposal
	}
	return specs, nil
}

// Only the selected before/after fields reach the private host review.
// The state fingerprint binds additional preconditions without saving raw
// manifests, service definitions, secrets or host CLI output.
type changePreview struct {
	Spec    changeSpec `json:"spec"`
	Before  int        `json:"before"`
	Current string     `json:"current,omitempty"`
	Details []string   `json:"details,omitempty"`
	State   string     `json:"state"`
	// Target binds the expected post-write configuration to this resource
	// incarnation. Primary binds the original ECS deployment, if applicable.
	Target  string `json:"target,omitempty"`
	Primary string `json:"primary,omitempty"`
}

// Derive the exact inverse from the approved snapshot for both review and
// execution. A restart is not reversible. Scaling alongside it still is.
func (v changePreview) inverse() (changeSpec, bool) {
	s := v.Spec
	back := changeSpec{Platform: s.Platform, Name: s.Name}
	if s.Count != nil {
		back.Count = &v.Before
	}
	if s.Version != "" {
		back.Version, back.Container = v.Current, s.Container
		if back.Version == "" {
			return changeSpec{}, false
		}
	}
	return back, back.valid()
}

// For a manual recovery after a lost response there is no acceptance token.
// The broker still requires the expected resource and exact changed values.
type restoration struct {
	original       changePreview
	accepted       string
	requireFailure bool
}

func changeDigest(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// A fresh inspection constructs the only possible mutation. The closure
// never crosses a process boundary or comes from an approval file.
type inspectedChange struct {
	preview changePreview
	apply   func() error
	// Only meaningful after apply reports a confirmed response.
	accepted func() string
	observe  func(context.Context) workloadState
}

func (s inspectedChange) executable() bool {
	return s.apply != nil && s.observe != nil && s.accepted != nil
}
