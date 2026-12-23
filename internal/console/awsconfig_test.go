package console

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/settings"
)

func configFixture(t *testing.T, data string) string {
	t.Helper()
	home := t.TempDir()
	dir := filepath.Join(home, ".aws")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return home
}

func TestScanAWSProfiles(t *testing.T) {
	home := configFixture(t, "\ufeff"+`[default]
region = us-east-1
aws_secret_access_key = SECRET
aws_access_key_id = SECRET
[profile "ops"]
  sso_session = SECRET
  region = eu-central-1
  sso_account_id = 123456789012
  sso_role_name = SECRET
  credential_process = SECRET
  s3 =
    region = us-west-2
[sso-session SECRET]
sso_region = us-east-2
sso_start_url = SECRET
[profile target]
source_profile = ops
role_arn = arn:aws:iam::111122223333:role/path/SECRET
[profile other]
sso_region = us-east-1
[services SECRET]
region = us-east-1
[profile bad name]
region = us-east-2
`)
	credentials := filepath.Join(home, ".aws", "credentials")
	if err := os.WriteFile(credentials, []byte("[profile SECRET]\naws_session_token = SECRET"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONFIG_FILE", credentials)
	t.Setenv("AWS_REGION", "us-west-1")
	got, err := settings.ScanAWSConfig(home)
	want := []settings.ProfileHint{
		{Name: "default", Region: "us-east-1"},
		{Name: "ops", Region: "eu-central-1", Account: "123456789012"},
		{Name: "other"},
		{Name: "target", Account: "111122223333"},
	}
	if err != nil || !slices.Equal(got, want) {
		t.Fatal(got, err)
	}
	for _, asJSON := range []bool{false, true} {
		var out bytes.Buffer
		if err = settings.PrintScan(&out, got, asJSON); err != nil {
			t.Fatal(err)
		}
		text := out.String()
		if strings.Contains(text, "SECRET") || strings.Contains(text, "123456789012") || strings.Contains(text, "111122223333") || !strings.Contains(text, "…9012") || asJSON && !json.Valid(out.Bytes()) {
			t.Fatal(text)
		}
	}
}

func TestAmbiguousProfileHints(t *testing.T) {
	got, err := settings.ParseAWSConfig(strings.NewReader(`[profile a]
region = us-west-2
region = eu-central-1
sso_account_id = 123456789012
role_arn = arn:aws:iam::444455556666:role/team
[profile b]
region = us-west-2
[profile b]
sso_account_id = 123456789012
[profile c]
region = invalid
role_arn = arn:aws:iam::444455556666:user/alice
[profile d]
sso_account_id = 123
`))
	if err != nil || !slices.Equal(got, []settings.ProfileHint{{Name: "a"}, {Name: "b"}, {Name: "c"}, {Name: "d"}}) {
		t.Fatal(got, err)
	}
}

func TestConfigScanBoundaries(t *testing.T) {
	home := t.TempDir()
	if hints, err := settings.ScanAWSConfig(home); err != nil || len(hints) > 0 {
		t.Fatal(err, hints)
	}
	if err := os.Mkdir(filepath.Join(home, ".aws"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, ".aws", "credentials"), filepath.Join(home, ".aws", "config")); err != nil {
		t.Fatal(err)
	}
	if _, err := settings.ScanAWSConfig(home); !errors.Is(err, settings.ErrAWSConfig) {
		t.Fatal(err)
	}
	for _, data := range []string{strings.Repeat("# data\n", 160000), strings.Repeat("x", 70000)} {
		if hints, err := settings.ParseAWSConfig(strings.NewReader("[profile valid]\n" + data)); !errors.Is(err, settings.ErrAWSConfig) || hints != nil {
			t.Fatal(err, hints)
		}
	}
}

func TestSetupScansBeforeReview(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	home := configFixture(t, `[profile first]
region = eu-central-1
sso_account_id = 123456789012
[profile second]
region = us-east-1
`)
	cwd := t.TempDir()
	c := New(home, cwd, aws.Scope{}, true)
	if c.page != chooseProfile || c.work != nil {
		t.Fatal(c.page)
	}
	screen := render(t, c, 80, 24)
	if !strings.Contains(screen, "…9012") || strings.Contains(screen, "123456789012") {
		t.Fatal(screen)
	}
	press(c, "\r")
	if c.page != setupPage || c.field != 3 || c.proposed() != (aws.Scope{Profile: "first", Region: "eu-central-1", Account: "123456789012", Cluster: "*"}) {
		t.Fatal(c.draft, c.field)
	}
	press(c, "*\x10j\r")
	if c.field != 1 || c.proposed() != (aws.Scope{Profile: "second", Region: "us-east-1", Cluster: "*"}) {
		t.Fatal("scope carried over", c.draft)
	}
	press(c, "\x10k\r\r")
	if c.page != review || c.work != nil {
		t.Fatal(c.page)
	}
	if _, err := settings.Checkout(home, cwd, nil); !errors.Is(err, settings.ErrNoSettings) {
		t.Fatal(err)
	}
}

func TestSetupSingleAndSaved(t *testing.T) {
	home := configFixture(t, `[profile audit]
region = eu-central-1
role_arn = arn:aws:iam::123456789012:role/Audit
`)
	c := New(home, t.TempDir(), aws.Scope{}, false)
	if c.page != setupPage || c.work != nil || c.field != 3 || c.draft[1] != "123456789012" {
		t.Fatal(c.draft)
	}
	existing := aws.Scope{Profile: "audit", Account: "111122223333", Region: "us-west-2", Cluster: "*"}
	c = New(home, t.TempDir(), existing, true)
	if c.proposed() != existing {
		t.Fatal("replaced saved values")
	}
	press(c, "\x15other\r")
	if c.proposed() != (aws.Scope{Profile: "other", Cluster: "*"}) {
		t.Fatal("stale profile details", c.draft)
	}
}
