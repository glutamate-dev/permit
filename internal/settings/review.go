package settings

import (
	"encoding/json"

	"github.com/glutamate-dev/permit/internal/bounded"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/policy"
)

// Reviews are transient and single-use. They never carry a reusable grant.
const maxReview = 64 << 10

func PublishPlan(home string, plan changes.Plan) error {
	if !plan.Valid() {
		return policy.ErrGrant
	}
	return publishReview(home, "change", plan.ID, plan)
}

func PublishDecision(home string, decision changes.Decision) error {
	if !decision.Valid() {
		return policy.ErrGrant
	}
	return publishReview(home, "decision", decision.ID, decision)
}

func publishReview(home, kind, id string, value any) error {
	data, err := json.Marshal(value)
	if err != nil || len(data) > maxReview {
		return policy.ErrGrant
	}
	return writeNew(home, kind, id, data)
}

func ReadPlan(home, id string) (changes.Plan, error) {
	var p changes.Plan
	if err := readReview(home, "change", id, &p); err != nil || p.ID != id || !p.Valid() {
		return changes.Plan{}, policy.ErrGrant
	}
	return p, nil
}

func ReadDecision(home, id string) (changes.Decision, error) {
	var d changes.Decision
	if err := readReview(home, "decision", id, &d); err != nil || d.ID != id || !d.Valid() {
		return changes.Decision{}, policy.ErrGrant
	}
	return d, nil
}

func readReview(home, kind, id string, target any) error {
	path, err := GrantFile(home, kind, id)
	if err != nil || !changes.IDPattern.MatchString(id) {
		return policy.ErrGrant
	}
	raw, err := privateData(path, maxReview)
	if err != nil {
		return policy.ErrGrant
	}
	return bounded.DecodeJSON(raw, target)
}
