package policy

import "errors"

var ErrApproval = errors.New("expected a private, valid approval. Check the saved files and their permissions")

// Hints are made only from static text and recognized catalog names. Neither
// rejected arguments nor the host CLI's stderr belong in agent feedback.
type Problem struct {
	Code string
	Hint string
}

func (e *Problem) Error() string {
	if e.Code == "usage" {
		return "Permit [usage] · " + e.Hint
	}
	return "Permit denied [" + e.Code + "] · " + e.Hint
}

func (e *Problem) Unwrap() error { return ErrDenied }

func UsageError(hint string) error { return &Problem{"usage", hint} }

func ScopeError(hint string) error { return &Problem{"scope", hint} }

func Denied(hint string) error { return &Problem{"policy", hint} }

func Code(err error) string {
	var problem *Problem
	if errors.As(err, &problem) {
		return problem.Code
	}
	if errors.Is(err, ErrDenied) {
		return "policy"
	}
	return "failed"
}

var ErrDenied = errors.New("Permit denied [policy] · Only catalog reads are allowed. Run aws help")
