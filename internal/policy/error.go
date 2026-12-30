// Package policy holds the refusals that an agent may see.
package policy

import "errors"

// Problem explains a refusal and names the next step. Hints are made only from
// static text, names in the command catalog and what the caller wrote.
type Problem struct {
	Code string // "usage" for a mistake that the caller can correct, else "refused"
	Hint string
}

func (e *Problem) Error() string {
	if e.Code == "usage" {
		return "Permit · " + e.Hint
	}
	return "Permit refused this · " + e.Hint
}

func UsageError(hint string) error { return &Problem{"usage", hint} }

func Denied(hint string) error { return &Problem{"refused", hint} }

// Code is "usage", "refused" or, for any other error, "failed".
func Code(err error) string {
	var problem *Problem
	if errors.As(err, &problem) {
		return problem.Code
	}
	return "failed"
}
