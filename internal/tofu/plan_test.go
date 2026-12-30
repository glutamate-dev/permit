package tofu

import (
	"os"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws/mask"
)

func fixture(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("testdata/plan.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func parse(t *testing.T, text string) Plan {
	t.Helper()
	p, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRealPlan(t *testing.T) {
	p := parse(t, fixture(t))
	text := p.Text()
	for _, want := range []string{"- terraform_data.gone[0] · delete", `input · "one" → "two"`, `triggers_replace · "one" → "two" · forces the replacement`, `output · "one" → ` + Unknown, "~ output o · update", mask.Text} {
		if !strings.Contains(text, want) {
			t.Error("missing", want)
		}
	}
	if strings.Contains(text, "TOPSECRET") || strings.Contains(text, "a b") {
		t.Error(text)
	}
	if p.Summary() != "2 to update · 1 to replace · 1 to delete" || p.Destroys() != 2 || p.Empty() {
		t.Error(p.Summary())
	}
}

func plan(changes ...string) string {
	return `{"format_version":"1.2","errored":false,"resource_changes":[` + strings.Join(changes, ",") + `]}`
}

func resource(address, change string) string {
	return `{"address":"` + address + `","mode":"managed","change":` + change + `}`
}

// Two plans are equal only if they would do the same, secrets included.
func TestDigest(t *testing.T) {
	key := []byte("key")
	raw := fixture(t)
	digest := parse(t, raw).Digest(key)
	for name, text := range map[string]string{
		"value":       strings.Replace(raw, `"input": "two"`, `"input": "three"`, 1),
		"secret":      strings.Replace(raw, `"password": "TOPSECRET"`, `"password": "OTHER"`, 1),
		"old value":   strings.Replace(raw, `"input": "one"`, `"input": "zero"`, 1),
		"address":     strings.Replace(raw, "terraform_data.keep", "terraform_data.kept", 1),
		"provider":    strings.Replace(raw, "terraform.io/builtin/terraform", "evil/x", 1),
		"output":      strings.Replace(raw, `"after": "two",`+"\n   "+`"after_unknown": false`, `"after": "x",`+"\n   "+`"after_unknown": false`, 1),
		"replacement": strings.Replace(raw, "\"delete\",\n     \"create\"", "\"create\",\n     \"delete\"", 1),
	} {
		if text == raw {
			t.Fatal("the fixture has no", name)
		}
		if parse(t, text).Digest(key) == digest {
			t.Error("same digest for another", name)
		}
	}
	if parse(t, raw).Digest(key) != digest || parse(t, raw).Digest([]byte("other")) == digest {
		t.Error("the digest is not stable or ignores its key")
	}
	untouched := strings.Replace(raw, `"input": "c"`, `"input": "d"`, 1)
	if untouched == raw || parse(t, untouched).Digest(key) != digest {
		t.Error("a resource that stays the same changes the digest")
	}
}

func TestParseRefuses(t *testing.T) {
	update := resource("a.b", `{"actions":["update"],"before":{"x":1},"after":{"x":2}}`)
	for name, text := range map[string]string{
		"nothing":        ``,
		"other version":  strings.Replace(plan(update), "1.2", "2.0", 1),
		"no status":      strings.Replace(plan(update), `"errored":false,`, ``, 1),
		"failed plan":    strings.Replace(plan(update), "false", "true", 1),
		"unknown action": strings.Replace(plan(update), `"update"`, `"explode"`, 1),
		"no action":      strings.Replace(plan(update), `"update"`, ``, 1),
		"no address":     strings.Replace(plan(update), "a.b", "", 1),
		"unknown mode":   strings.Replace(plan(update), "managed", "ephemeral", 1),
	} {
		if _, err := Parse([]byte(text)); err == nil {
			t.Error("accepted", name)
		}
	}
	parse(t, plan(update))
}

func TestText(t *testing.T) {
	policy := `{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"%s\"}],\"Padding\":\"` + strings.Repeat("x", 3000) + `\"}`
	for name, test := range map[string]struct {
		change string
		want   []string
		not    []string
	}{
		"policy": {`{"actions":["update"],"before":{"policy":"` + strings.Replace(policy, "%s", "s3:Get", 1) + `"},"after":{"policy":"` + strings.Replace(policy, "%s", "*", 1) + `"}}`,
			[]string{`policy.Statement[0].Action · "s3:Get" → "*"`}, []string{"xxx"}},
		"new policy":  {`{"actions":["create"],"before":null,"after":{"policy":"{\"Action\":\"*\"}","none":null}}`, []string{`policy.Action · "*"`}, []string{"none"}},
		"same policy": {`{"actions":["update"],"before":{"p":"{\"a\":1}"},"after":{"p":"{ \"a\":1}"}}`, []string{"p · "}, nil},
		"sensitive": {`{"actions":["update"],"before":{"a":"one","b":[1]},"after":{"a":"two","b":[2]},"before_sensitive":{"a":true,"b":true},"after_sensitive":{"a":true,"b":true}}`,
			[]string{"a · " + mask.Text + " → " + mask.Text + " · changed", "b · " + mask.Text}, []string{"one", "two", "[1]", "[2]"}},
		"all sensitive":  {`{"actions":["update"],"before":{"a":"one"},"after":{"a":"two"},"before_sensitive":true,"after_sensitive":true}`, []string{mask.Text}, []string{"one", "two"}},
		"by name":        {`{"actions":["create"],"before":null,"after":{"master_password":"hunter22"}}`, []string{"master_password · " + mask.Text}, []string{"hunter22"}},
		"only one side":  {`{"actions":["update"],"before":{"a":"old"},"after":{"a":"new"},"before_sensitive":{"a":true}}`, []string{mask.Text + ` → "new"`}, []string{"old"}},
		"control codes":  {`{"actions":["update"],"before":{"a":"x"},"after":{"a":"\u001b[2K\u202e"}}`, []string{`\\u001b[2K`}, []string{"\x1b", "\u202e"}},
		"unknown inside": {`{"actions":["create"],"before":null,"after":{"l":[{"n":1}]},"after_unknown":{"l":[{"id":true}],"arn":true}}`, []string{"l[0].id · " + Unknown, "l[0].n · 1", "arn · " + Unknown}, nil},
		"shorter list":   {`{"actions":["update"],"before":{"l":["a","b"]},"after":{"l":["a"]}}`, []string{`l[1] · "b" → none`}, []string{"l[0]"}},
		"large number":   {`{"actions":["update"],"before":{"n":9007199254740993},"after":{"n":9007199254740992}}`, []string{"9007199254740993 → 9007199254740992"}, nil},
		"long value":     {`{"actions":["create"],"before":null,"after":{"a":"` + strings.Repeat("y", 2500) + `"}}`, []string{"more characters)"}, nil},
	} {
		text := parse(t, plan(resource("aws_x.y", test.change))).Text()
		for _, want := range test.want {
			if !strings.Contains(text, want) {
				t.Errorf("%s: missing %q in\n%.600s", name, want, text)
			}
		}
		for _, not := range test.not {
			if strings.Contains(text, not) {
				t.Errorf("%s: contains %q", name, not)
			}
		}
	}
}

func TestNamesHoldNoKeys(t *testing.T) {
	create := `{"actions":["create"],"before":null,"after":{}}`
	p := parse(t, plan(
		resource(`module.a[\"PRIVATE ] \\\" x\"].aws_x.y[0]`, create), resource(`aws_x.z[\"PRIVATE\"]`, create), resource(`aws_x.z[\"OTHER\"]`, create), resource("aws_x.same", `{"actions":["no-op"]}`)))
	got := ""
	for _, r := range p.Names() {
		got += r.Kind + " " + r.Name + "\n"
	}
	if got != "create aws_x.z\ncreate module.a.aws_x.y\n" {
		t.Errorf("%q", got)
	}
}

func TestOnlyRealDrift(t *testing.T) {
	for name, test := range map[string]struct {
		before, after string
		want          bool
	}{
		"tags appear empty":      {`{"name":"x","tags":null}`, `{"name":"x","tags":{}}`, false},
		"empty text and list":    {`{"key":null,"l":null}`, `{"key":"","l":[]}`, false},
		"nested empty":           {`{"block":[{"a":1,"b":null}]}`, `{"block":[{"a":1,"b":{}}]}`, false},
		"value":                  {`{"days":1}`, `{"days":2}`, true},
		"text removed":           {`{"key":"x"}`, `{"key":""}`, true},
		"tag added":              {`{"tags":{}}`, `{"tags":{"a":"b"}}`, true},
		"tag with empty value":   {`{"tags":null}`, `{"tags":{"a":""}}`, true},
		"last tag removed":       {`{"tags":{"a":"b"}}`, `{"tags":{}}`, true},
		"switched on":            {`{"public":null}`, `{"public":true}`, true},
		"list entry":             {`{"cidr":["a"]}`, `{"cidr":["a","b"]}`, true},
		"empty list entry":       {`{"l":[]}`, `{"l":[{}]}`, true},
		"deleted in the console": {`{"name":"x"}`, `null`, true},
	} {
		text := strings.TrimSuffix(plan(), "}") + `,"resource_drift":[` + resource("a.b", `{"actions":["update"],"before":`+test.before+`,"after":`+test.after+`}`) + `]}`
		if got := len(parse(t, text).Drift) == 1; got != test.want {
			t.Error(name, got)
		}
	}
}

func TestMovesImportsAndDrift(t *testing.T) {
	text := strings.TrimSuffix(plan(
		`{"address":"a.new","previous_address":"a.old","mode":"managed","change":{"actions":["no-op"]}}`,
		`{"address":"a.in","mode":"managed","change":{"actions":["no-op"],"importing":{"id":"x"}}}`,
		`{"address":"a.x","deposed":"0123","mode":"managed","change":{"actions":["delete"]}}`,
		resource("a.f", `{"actions":["forget"]}`)), "}") + `,"resource_drift":[` + resource("a.drifted", `{"actions":["update"]}`) + `]}`
	p := parse(t, text)
	for _, want := range []string{"= a.new · keep · moved from a.old", "= a.in · keep · imported", "a.x (left over from a replacement) · delete", "x a.f · forget", "Changed outside OpenTofu since its last run · a.drifted"} {
		if !strings.Contains(p.Text(), want) {
			t.Error("missing", want, p.Text())
		}
	}
	if got := parse(t, plan()); !got.Empty() || got.Summary() != "No changes" {
		t.Error(got)
	}
}
