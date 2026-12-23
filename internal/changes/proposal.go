package changes

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/kube"
	"github.com/glutamate-dev/permit/internal/policy"
)

// A proposal is data, never a shell program or an argv for a host tool.
// One line per target means one forward update and at most one matching
// restoration per attempt. Only the broker can construct a restoration.
const (
	MaxSteps         = 8
	MaxProposalBytes = 6000
	maxCount         = 100
)

const ProposalHelp = `Inside a changes session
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
	ErrProposal      = policy.UsageError("Invalid change set. Run permit changes help for the line format and limits")
	ErrChangeState   = errors.New("Cannot verify target state. Check access, resource identity and deployment type")
	ErrDrift         = errors.New("Target state changed. Review a new proposal")
	ErrNoEffect      = policy.UsageError("Proposal includes an unchanged count or version. Omit unchanged fields")
	ErrUnconfirmed   = errors.New("Write outcome unconfirmed. Verify live state before any further changes")
	ErrWriteRejected = errors.New("Provider rejected the write")
	TaskVersion      = regexp.MustCompile(`^([a-zA-Z0-9_][a-zA-Z0-9_-]{0,254}):[1-9][0-9]{0,8}$`)
	imageName        = regexp.MustCompile(`^((?:[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]{1,5})?/)?[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*)(?::([a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}))?(?:@(sha256:[0-9a-f]{64}))?$`)
)

type Spec struct {
	Platform  string `json:"platform"`
	Name      string `json:"name"`
	Count     *int   `json:"count,omitempty"`
	Restart   bool   `json:"restart,omitempty"`
	Container string `json:"container,omitempty"`
	Version   string `json:"version,omitempty"`
}

func (s Spec) Target() string { return s.Platform + " " + s.Name }

func (s Spec) Inspection() string { return s.Platform + " inspect" }

func (s Spec) Valid() bool {
	if s.Count == nil && !s.Restart && s.Version == "" || s.Restart && s.Version != "" ||
		s.Count != nil && (*s.Count < 0 || *s.Count > maxCount) {
		return false
	}
	switch s.Platform {
	case "kube":
		if !kube.ValidName(s.Name) {
			return false
		}
		if s.Version == "" {
			return s.Container == ""
		}
		img := ImageParts(s.Version)
		return kube.Label.MatchString(s.Container) && img != nil && (img[3] != "" || img[2] != "" && img[2] != "latest")
	case "ecs":
		return aws.SimpleID.MatchString(s.Name) && s.Container == "" && (s.Version == "" || TaskVersion.MatchString(s.Version))
	}
	return false
}

func ImageParts(value string) []string {
	if len(value) > 512 {
		return nil
	}
	return imageName.FindStringSubmatch(value)
}

func ParseProposal(raw string) ([]Spec, error) {
	if len(raw) == 0 || len(raw) > MaxProposalBytes {
		return nil, ErrProposal
	}
	for _, ch := range raw {
		if ch != '\n' && ch != '\t' && ch != '\r' && (ch < 32 || ch > 126) {
			return nil, ErrProposal
		}
	}
	var specs []Spec
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 3 || len(f) > 4 || len(specs) >= MaxSteps {
			return nil, ErrProposal
		}
		s := Spec{Platform: f[0], Name: f[1]}
		for _, option := range f[2:] {
			k, v, hasValue := strings.Cut(option, "=")
			switch {
			case option == "restart" && !s.Restart:
				s.Restart = true
			case (k == "replicas" && s.Platform == "kube" || k == "desired" && s.Platform == "ecs") && s.Count == nil:
				n, err := strconv.Atoi(v)
				if err != nil || strconv.Itoa(n) != v {
					return nil, ErrProposal
				}
				s.Count = &n
			case strings.HasPrefix(k, "image:") && s.Platform == "kube" && s.Version == "" && hasValue && v != "":
				s.Container, s.Version = strings.TrimPrefix(k, "image:"), v
			case k == "task" && s.Platform == "ecs" && s.Version == "" && hasValue && v != "":
				s.Version = v
			default:
				return nil, ErrProposal
			}
		}
		if !s.Valid() || seen[s.Target()] {
			return nil, ErrProposal
		}
		seen[s.Target()] = true
		specs = append(specs, s)
	}
	if len(specs) == 0 {
		return nil, ErrProposal
	}
	return specs, nil
}

// Only the selected before/after fields reach the private host review.
// The state fingerprint binds additional preconditions without saving raw
// manifests, service definitions, secrets or host CLI output.
type Preview struct {
	Spec    Spec     `json:"spec"`
	Before  int      `json:"before"`
	Current string   `json:"current,omitempty"`
	Details []string `json:"details,omitempty"`
	State   string   `json:"state"`
	// Target binds the expected post-write configuration to this resource
	// incarnation. Primary binds the original ECS deployment, if applicable.
	Target  string `json:"target,omitempty"`
	Primary string `json:"primary,omitempty"`
}

// Derive the exact inverse from the approved snapshot for both review and
// execution. A restart is not reversible. Scaling alongside it still is.
func (v Preview) Inverse() (Spec, bool) {
	s := v.Spec
	back := Spec{Platform: s.Platform, Name: s.Name}
	if s.Count != nil {
		back.Count = &v.Before
	}
	if s.Version != "" {
		back.Version, back.Container = v.Current, s.Container
		if back.Version == "" {
			return Spec{}, false
		}
	}
	return back, back.Valid()
}

// For a manual recovery after a lost response there is no acceptance token.
// The broker still requires the expected resource and exact changed values.
type Restoration struct {
	Original       Preview
	Accepted       string
	RequireFailure bool
}

func Digest(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// A fresh inspection constructs the only possible mutation. The closure
// never crosses a process boundary or comes from an approval file.
type Prepared struct {
	Preview Preview
	Apply   func() error
	// Only meaningful after apply reports a confirmed response.
	Accepted func() string
	Observe  func(context.Context) WorkloadState
}

func (s Prepared) Executable() bool {
	return s.Apply != nil && s.Observe != nil && s.Accepted != nil
}
