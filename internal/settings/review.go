package settings

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/policy"
)

// Reviews are transient and single-use. They never carry reusable authority.
const maxReview = 64 << 10

func PublishPlan(home string, plan changes.Plan) error {
	if !plan.Valid() {
		return policy.ErrApproval
	}
	return publishReview(home, "change", plan.ID, plan)
}

func PublishDecision(home string, decision changes.Decision) error {
	if !decision.Valid() {
		return policy.ErrApproval
	}
	return publishReview(home, "decision", decision.ID, decision)
}

func publishReview(home, kind, id string, value any) error {
	data, err := json.Marshal(value)
	if err != nil || len(data) > maxReview || CheckDir(home, true) != nil {
		return policy.ErrApproval
	}
	path, err := ReviewFile(home, kind, id)
	if err != nil {
		return err
	}
	return publish(path, data, true)
}

// ReviewFile locates a pending "change" or its "decision".
func ReviewFile(home, kind, id string) (string, error) {
	if !slices.Contains([]string{"change", "decision"}, kind) || !changes.IDPattern.MatchString(id) || CheckDir(home, false) != nil {
		return "", policy.ErrApproval
	}
	return filepath.Join(Dir(home), kind+"-"+id+".json"), nil
}

// ReviewIDs lists the change sets that have a file of this kind.
func ReviewIDs(home, kind string) ([]string, error) {
	if err := CheckDir(home, false); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, policy.ErrApproval
	}
	entries, err := os.ReadDir(Dir(home))
	if err != nil {
		return nil, policy.ErrApproval
	}
	var ids []string
	for _, e := range entries {
		id, ok := strings.CutPrefix(e.Name(), kind+"-")
		id, isJSON := strings.CutSuffix(id, ".json")
		if ok && isJSON && changes.IDPattern.MatchString(id) {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

func ReadPlan(home, id string) (changes.Plan, error) {
	var p changes.Plan
	if err := readReview(home, "change", id, &p); err != nil || p.ID != id || !p.Valid() {
		return changes.Plan{}, policy.ErrApproval
	}
	return p, nil
}

func ReadDecision(home, id string) (changes.Decision, error) {
	var d changes.Decision
	if err := readReview(home, "decision", id, &d); err != nil || d.ID != id || !d.Valid() {
		return changes.Decision{}, policy.ErrApproval
	}
	return d, nil
}

func readReview(home, kind, id string, target any) error {
	path, err := ReviewFile(home, kind, id)
	if err != nil {
		return err
	}
	raw, err := privateData(path, maxReview)
	if err != nil {
		return policy.ErrApproval
	}
	return bounded.DecodeJSON(raw, target)
}
