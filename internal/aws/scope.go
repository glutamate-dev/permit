package aws

import (
	"errors"
	"regexp"
)

func ValidProfile(name string) bool {
	return len(name) <= 255 && ProfileName.MatchString(name)
}

var RoleIDPattern = regexp.MustCompile(`^AROA[A-Z0-9]{12,60}$`)

type Role struct{ ID, Name string }

type Scope struct {
	Profile, Account, Region, Cluster string
	Deny                              string `json:",omitempty"`
	RoleID                            string `json:",omitempty"` // Local broker only. Stable across assumed-role sessions.
}

var (
	NamePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$`)
	ProfileName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.@-]*$`)
	AccountID   = regexp.MustCompile(`^[0-9]{12}$`)
	RegionName  = regexp.MustCompile(`^[a-z]+-[a-z]+-[0-9]+$`)
)

// Wildcards are a local option only. Never pass one to the AWS CLI.
func (s Scope) ValidateLocal() error {
	if !ValidProfile(s.Profile) || !AccountID.MatchString(s.Account) || len(s.Region) > 64 || !RegionName.MatchString(s.Region) ||
		!s.validSelection() {
		return errors.New("invalid local scope or permission selection")
	}
	if s.RoleID != "" && !RoleIDPattern.MatchString(s.RoleID) {
		return errors.New("invalid assumed-role ID")
	}
	return nil
}

func (s Scope) PinLabel() string {
	if s.RoleID != "" {
		return "role …" + s.RoleID[len(s.RoleID)-4:]
	}
	return "account only"
}

func ClusterLabel(cluster string) string {
	switch cluster {
	case "":
		return "listing only"
	case "*":
		return "all clusters"
	default:
		return cluster
	}
}

// An empty stored cluster allows listing only. A dash selects this explicitly.
func LocalCluster(input string) string {
	switch input {
	case "":
		return "*"
	case "-":
		return ""
	default:
		return input
	}
}

// LabelCluster reverses ClusterLabel for a scope read from a snapshot.
func LabelCluster(label string) string {
	switch label {
	case ClusterLabel(""):
		return ""
	case ClusterLabel("*"):
		return "*"
	}
	return label
}

func ClusterInput(cluster string) string {
	switch cluster {
	case "":
		return "-"
	case "*":
		return ""
	default:
		return cluster
	}
}

func (b Scope) ECSPrefix() string {
	return "arn:aws:ecs:" + b.Region + ":" + b.Account + ":"
}
