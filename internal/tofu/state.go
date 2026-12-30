package tofu

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Backend is where OpenTofu keeps the state of a target.
type Backend struct {
	Type   string         `json:"type"`
	Config map[string]any `json:"config"`
}

var (
	// Credentials, endpoints and files of the operator are missing here on
	// purpose. Permit supplies the login itself.
	s3Options = []string{"acl", "assume_role", "bucket", "dynamodb_table", "encrypt", "key", "kms_key_id", "region", "role_arn", "use_lockfile", "use_path_style", "workspace_key_prefix",
		"skip_credentials_validation", "skip_metadata_api_check", "skip_region_validation", "skip_requesting_account_id", "skip_s3_checksum"}
	workspaceName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,90}$`)
	bucketName    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,62}$`)
)

// InstalledBackend reads what "tofu init" recorded in .terraform. A person
// reviews the result before Permit uses it. dir is the physical directory of
// the configuration.
func InstalledBackend(data []byte, dir string) (Backend, error) {
	var recorded struct{ Backend *Backend }
	if len(data) > 0 && json.Unmarshal(data, &recorded) != nil {
		return Backend{}, errors.New("cannot read where OpenTofu keeps the state. Run tofu init again")
	}
	if recorded.Backend == nil {
		return Backend{Type: "local", Config: map[string]any{"path": filepath.Join(dir, "terraform.tfstate")}}, nil
	}
	b := Backend{Type: recorded.Backend.Type, Config: map[string]any{}}
	for name, value := range recorded.Backend.Config {
		if value != nil && value != "" && value != false {
			b.Config[name] = value
		}
	}
	switch b.Type {
	case "local":
		path, _ := b.Config["path"].(string)
		if path == "" {
			path = "terraform.tfstate"
		}
		if !filepath.IsAbs(path) {
			path = filepath.Join(dir, path)
		}
		b.Config = map[string]any{"path": path}
	case "s3":
		// The person's profile is replaced by Permit's login.
		delete(b.Config, "profile")
	}
	return b, b.Valid()
}

func (b Backend) Valid() error {
	switch b.Type {
	case "local":
		if path, ok := b.Config["path"].(string); !ok || !filepath.IsAbs(path) || filepath.Clean(path) != path || len(b.Config) != 1 {
			return errors.New("expected one file for the local state")
		}
		return nil
	case "s3":
		for _, name := range sortedKeys(b.Config) {
			if !slices.Contains(s3Options, name) {
				return fmt.Errorf("Permit does not support the option %q of the S3 state", clean(name))
			}
		}
		bucket, _ := b.Config["bucket"].(string)
		key, _ := b.Config["key"].(string)
		region, _ := b.Config["region"].(string)
		if !bucketName.MatchString(bucket) || key == "" || region == "" {
			return errors.New("the S3 state needs a bucket, a key and a region")
		}
		return nil
	}
	return fmt.Errorf("Permit supports state in S3 or in a local file, not %q", clean(b.Type))
}

// Text names the place of the state for a reviewer.
func (b Backend) Text() string {
	if b.Type == "local" {
		return "local file " + clean(fmt.Sprint(b.Config["path"]))
	}
	parts := []string{fmt.Sprintf("s3://%v/%v in %v", b.Config["bucket"], b.Config["key"], b.Config["region"])}
	for _, name := range sortedKeys(b.Config) {
		if !slices.Contains([]string{"bucket", "key", "region"}, name) {
			value, _ := json.Marshal(b.Config[name])
			parts = append(parts, name+" "+string(value))
		}
	}
	return clean(strings.Join(parts, " · "))
}

// Target is one OpenTofu directory that a person approved on the host. The
// checkout itself can change at any time and never widens it.
type Target struct {
	Dir string `json:"dir"` // relative to the checkout
	// Lock is the digest of the lock file, which fixes every provider.
	Lock      string   `json:"lock"`
	Providers []string `json:"providers"`
	Backend   Backend  `json:"backend"`
	Workspace string   `json:"workspace"`
}

func (t Target) Valid() error {
	if !filepath.IsLocal(t.Dir) || filepath.Clean(t.Dir) != t.Dir || !workspaceName.MatchString(t.Workspace) || !lockDigest.MatchString(t.Lock) {
		return errors.New("invalid OpenTofu target")
	}
	return t.Backend.Valid()
}

var (
	lockDigest   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	lockProvider = regexp.MustCompile(`^provider "([a-z0-9.-]+/[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+)" \{$`)
	lockVersion  = regexp.MustCompile(`^version\s*=\s*"([0-9A-Za-z.+-]+)"$`)
)

// Providers lists what a lock file fixes, for a reviewer. OpenTofu writes the
// file itself in this form. Anything else is refused, not skipped.
func Providers(lock []byte) ([]string, error) {
	bad := errors.New("cannot read the provider lock file. Run tofu init again")
	providers := []string{}
	name, inHashes := "", false
	for _, line := range strings.Split(string(lock), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case name == "":
			m := lockProvider.FindStringSubmatch(line)
			if m == nil {
				return nil, bad
			}
			name = m[1]
		case inHashes:
			inHashes = line != "]"
		case line == "}":
			providers = append(providers, name)
			name = ""
		case strings.HasPrefix(line, "hashes"):
			inHashes = !strings.HasSuffix(line, "]")
		case strings.HasPrefix(line, "constraints"):
		default:
			m := lockVersion.FindStringSubmatch(line)
			if m == nil {
				return nil, bad
			}
			name += " " + m[1]
		}
	}
	if name != "" {
		return nil, bad
	}
	return providers, nil
}
