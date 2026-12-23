package policy

import (
	"regexp"
	"strings"
)

// Resource contains one approved identifier. Kind is a fixed request
// option or selected response path, never a user-supplied label.
type Resource struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

var resourcePath = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,120}$`)
var resourceName = regexp.MustCompile(`^[a-zA-Z0-9_./:+@=-]{1,512}$`)

func (r Resource) Valid() bool {
	return resourcePath.MatchString(r.Kind) && resourceName.MatchString(r.Name) &&
		!strings.HasPrefix(r.Name, "arn:") && !strings.Contains(r.Name, "//") && !strings.Contains(r.Name, "..")
}
