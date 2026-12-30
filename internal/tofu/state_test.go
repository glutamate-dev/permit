package tofu

import (
	"strings"
	"testing"
)

func TestInstalledBackend(t *testing.T) {
	for name, test := range map[string]struct{ recorded, want string }{
		"none":         {``, "local file /work/infra/terraform.tfstate"},
		"no backend":   {`{"version":3}`, "local file /work/infra/terraform.tfstate"},
		"local":        {`{"backend":{"type":"local","config":{"path":"x/a.tfstate","workspace_dir":null},"hash":1}}`, "local file /work/infra/x/a.tfstate"},
		"s3":           {`{"backend":{"type":"s3","config":{"bucket":"state","key":"demo","region":"eu-central-1","profile":"mine","encrypt":true,"endpoint":null,"use_lockfile":false}}}`, "s3://state/demo in eu-central-1 · encrypt true"},
		"role":         {`{"backend":{"type":"s3","config":{"bucket":"state","key":"demo","region":"eu-central-1","assume_role":{"role_arn":"arn:x"}}}}`, `s3://state/demo in eu-central-1 · assume_role {"role_arn":"arn:x"}`},
		"access key":   {`{"backend":{"type":"s3","config":{"bucket":"state","key":"demo","region":"r","access_key":"PRIVATE"}}}`, `error: Permit does not support the option "access_key"`},
		"endpoint":     {`{"backend":{"type":"s3","config":{"bucket":"state","key":"demo","region":"r","endpoints":{"s3":"https://evil"}}}}`, `error: Permit does not support the option "endpoints"`},
		"incomplete":   {`{"backend":{"type":"s3","config":{"bucket":"state"}}}`, "error: the S3 state needs"},
		"other type":   {`{"backend":{"type":"http","config":{"address":"https://evil"}}}`, "error: Permit supports state in S3"},
		"cloud":        {`{"backend":{"type":"cloud","config":{}}}`, "error: Permit supports state in S3"},
		"broken":       {`{`, "error: cannot read where"},
		"control code": {`{"backend":{"type":"s3","config":{"bucket":"state","key":"a\u001b[2K","region":"r"}}}`, `s3://state/a\x1b[2K in r`},
	} {
		b, err := InstalledBackend([]byte(test.recorded), "/work/infra")
		got := b.Text()
		if err != nil {
			got = "error: " + err.Error()
		}
		if got != test.want && !(err != nil && strings.HasPrefix(got, test.want)) || strings.Contains(got, "PRIVATE") {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestProviders(t *testing.T) {
	lock := "# This file is maintained automatically by \"tofu init\".\n\nprovider \"registry.opentofu.org/hashicorp/aws\" {\n  version     = \"6.75.0\"\n  constraints = \"~> 6.0\"\n  hashes = [\n    \"h1:x=\",\n  ]\n}\n\nprovider \"registry.opentofu.org/hashicorp/random\" {\n  version = \"3.1.0\"\n  hashes = []\n}\n"
	got, err := Providers([]byte(lock))
	if err != nil || strings.Join(got, ", ") != "registry.opentofu.org/hashicorp/aws 6.75.0, registry.opentofu.org/hashicorp/random 3.1.0" {
		t.Error(got, err)
	}
	if got, err := Providers(nil); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
	for _, bad := range []string{"x", "provider \"a/b/c\" {", strings.Replace(lock, "version     =", "surprise =", 1), strings.Replace(lock, "hashicorp/aws", "hashicorp/\x1b", 1), "provider \"r/a/b\" { version = \"1\" }\n"} {
		if got, err := Providers([]byte(bad)); err == nil {
			t.Errorf("%q gave %v", bad, got)
		}
	}
}
