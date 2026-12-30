package settings

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/tofu"
)

var ErrNoTarget = errors.New("this OpenTofu directory has not been approved")

type savedTarget struct {
	Schema int
	Root   string
	Target tofu.Target
}

func targetPath(home, root, dir string) string {
	return filepath.Join(Dir(home), fmt.Sprintf("target-%x.json", sha256.Sum256([]byte(root+"\x00"+dir))))
}

// SaveTarget stores what a person approved on the host. root is the physical
// path of the checkout.
func SaveTarget(home, root string, t tofu.Target) error {
	if t.Valid() != nil || CheckDir(home, true) != nil {
		return policy.ErrApproval
	}
	data, err := json.Marshal(savedTarget{policy.Schema, root, t})
	if err != nil || len(data) > maxApproval {
		return policy.ErrApproval
	}
	return publish(targetPath(home, root, t.Dir), data, false)
}

func ReadTarget(home, root, dir string) (tofu.Target, error) {
	if err := CheckDir(home, false); errors.Is(err, os.ErrNotExist) {
		return tofu.Target{}, ErrNoTarget
	} else if err != nil {
		return tofu.Target{}, err
	}
	raw, err := privateData(targetPath(home, root, dir), maxApproval)
	if errors.Is(err, os.ErrNotExist) {
		return tofu.Target{}, ErrNoTarget
	}
	var s savedTarget
	if err != nil || bounded.DecodeJSON(raw, &s) != nil || s.Schema != policy.Schema || s.Root != root || s.Target.Dir != dir || s.Target.Valid() != nil {
		return tofu.Target{}, policy.ErrApproval
	}
	return s.Target, nil
}

// TofuPlan is one reviewed plan. Its changes are masked. The files it was made
// from wait in a private directory until it is applied or expires.
type TofuPlan struct {
	Schema    int
	ID        string
	Created   time.Time
	Root      string
	Target    tofu.Target
	Login     aws.Scope
	Caller    string
	Reason    string   `json:",omitempty"`
	Variables []string `json:",omitempty"`
	Version   string
	Run       string // name of the private directory
	Files     string // digest of the configuration in it
	Key       []byte
	Digest    string // digest of the exact changes, made with Key
	Changes   tofu.Plan
	Status    string
	Request   string // the history entry of the plan
}

// A plan is pending until a person applies it once.
const (
	PlanPending = "pending"
	PlanStarted = "started"
	PlanApplied = "applied"
	PlanFailed  = "failed"
	PlanChanged = "changed"
)

const (
	PlanLifetime = 24 * time.Hour
	maxTofuPlan  = 32 << 20
)

var (
	TofuPlanID = regexp.MustCompile(`^pl-[a-z2-7]{16}$`)
	runName    = regexp.MustCompile(`^[0-9]+$`)
)

func (p TofuPlan) valid() bool {
	return p.Schema == policy.Schema && TofuPlanID.MatchString(p.ID) && !p.Created.IsZero() && p.Target.Valid() == nil && p.Login.ValidateLocal() == nil &&
		runName.MatchString(p.Run) && len(p.Key) >= 16 && policy.DigestPattern.MatchString(p.Digest) && policy.DigestPattern.MatchString(p.Files) && p.Status != ""
}

func (p TofuPlan) Expired() bool { return time.Since(p.Created) > PlanLifetime }

// RunsDir holds the private copies. Sessions can neither read nor write it.
func RunsDir(home string) string { return filepath.Join(Dir(home), "runs") }

func (p TofuPlan) Path(home string) string { return filepath.Join(RunsDir(home), p.Run) }

func tofuPlanPath(home, id string) string { return filepath.Join(Dir(home), "plan-"+id+".json") }

func SaveTofuPlan(home string, p TofuPlan) error {
	if !p.valid() || CheckDir(home, true) != nil {
		return policy.ErrApproval
	}
	data, err := json.Marshal(p)
	if err != nil || len(data) > maxTofuPlan {
		return errors.New("the plan is too large to save for a review")
	}
	return publish(tofuPlanPath(home, p.ID), data, false)
}

func ReadTofuPlan(home, id string) (TofuPlan, error) {
	unknown := errors.New("no such plan. Run permit plan again")
	if !TofuPlanID.MatchString(id) {
		return TofuPlan{}, policy.UsageError("expected a plan ID such as pl-abcdefghijklmnop")
	}
	if CheckDir(home, false) != nil {
		return TofuPlan{}, unknown
	}
	raw, err := privateData(tofuPlanPath(home, id), maxTofuPlan)
	if errors.Is(err, os.ErrNotExist) {
		return TofuPlan{}, unknown
	}
	var p TofuPlan
	if err != nil || bounded.DecodeJSON(raw, &p) != nil || p.ID != id || !p.valid() {
		return TofuPlan{}, policy.ErrApproval
	}
	return p, nil
}

// ExpirePlans removes the private copies that no pending plan needs. A copy
// with a state that OpenTofu could not save stays.
func ExpirePlans(home string) error {
	entries, err := os.ReadDir(Dir(home))
	if err != nil {
		return err
	}
	for _, e := range entries {
		id, ok := strings.CutPrefix(strings.TrimSuffix(e.Name(), ".json"), "plan-")
		if !ok || !TofuPlanID.MatchString(id) {
			continue
		}
		p, err := ReadTofuPlan(home, id)
		if err != nil || p.Status != PlanPending || !p.Expired() {
			continue
		}
		if err := errors.Join(os.RemoveAll(p.Path(home)), os.Remove(tofuPlanPath(home, id))); err != nil {
			return err
		}
	}
	return nil
}
