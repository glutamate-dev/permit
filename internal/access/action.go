package access

import (
	"slices"

	"github.com/glutamate-dev/permit/internal/aws"
)

var changeActions = []string{"changes propose", "changes status", "changes scope", "changes review", "changes approve", "changes reject", "changes rollback"}

// ActionName returns a recognized operation or "unknown". It never repeats
// rejected input.
func ActionName(args []string) string {
	if len(args) > 0 && args[0] == "aws" {
		args = args[1:]
	}
	if i := aws.OperationIndex(args); i >= 0 && i+2 <= len(args) {
		if key := args[i] + " " + args[i+1]; slices.Contains(changeActions, key) || aws.KnownAction(key) {
			return key
		}
	}
	return "unknown"
}
