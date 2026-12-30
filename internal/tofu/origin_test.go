package tofu

import (
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws/mask"
)

// The configuration part follows a real plan of a configuration that tries to
// print a secret in different ways.
func TestAgentsSeeOnlyTheirOwnValues(t *testing.T) {
	const secret = "VE9QU0VDUkVU"
	create := func(after string) string { return `{"actions":["create"],"before":null,"after":` + after + `}` }
	text := strings.TrimSuffix(plan(
		resource("x.encoded", create(`{"input":"`+secret+`"}`)),
		resource("x.local", create(`{"input":{"`+secret+`":"`+secret+`"}}`)),
		resource("x.mixed", create(`{"input":"`+secret+`"}`)),
		resource("x.unlisted", create(`{"input":"`+secret+`"}`)),
		resource(`x.keyed[\"`+secret+`\"]`, create(`{"input":"`+secret+`"}`)),
		resource("module.m.x.inside", create(`{"input":"`+secret+`"}`)),
		resource("x.fixed", `{"actions":["update"],"before":{"input":"`+secret+`","size":1},"after":{"input":"fixed","size":2}}`),
		resource("x.variable", create(`{"input":"staging","block":[{"name":"mine","other":"`+secret+`"}]}`)),
	), "}") + `,"output_changes":{"o":{"actions":["create"],"before":null,"after":"` + secret + `"}},
	"resource_drift":[` + resource(`x.d[\"`+secret+`\"]`, `{"actions":["update"]}`) + `],
	"configuration":{"provider_config":{"aws":{"name":"aws","expressions":{"region":{"constant_value":"` + secret + `"}}}},"root_module":{"outputs":{"o":{"expression":{"references":["local.l"]}}},"resources":[
		{"address":"x.encoded","expressions":{"input":{"references":["data.aws_secretsmanager_secret_version.s"]}}},
		{"address":"x.local","expressions":{"input":{"references":["local.l"]}}},
		{"address":"x.mixed","expressions":{"input":{"references":["var.a","local.l"]}}},
		{"address":"x.keyed","expressions":{"input":{"references":["each.value"]}}},
		{"address":"x.inside","expressions":{"input":{"constant_value":"x"}}},
		{"address":"x.fixed","expressions":{"input":{"constant_value":"fixed"},"size":{}}},
		{"address":"x.variable","expressions":{"input":{"references":["var.env"]},"block":[{"name":{"constant_value":"mine"},"other":{"references":["data.x.y"]}}]}}]}}}`
	p := parse(t, text)
	if !strings.Contains(p.Text(), secret) || !strings.Contains(p.Text(), "provider aws · region ") {
		t.Fatal("the person lacks details", p.Text())
	}
	got := p.ForAgent()
	for _, want := range []string{"+ x.encoded · create\n    input · " + Hidden, "+ x.keyed[…] · create", `input · ` + Hidden + ` → "fixed"`, "size · " + Hidden + " → " + Hidden, `input · "staging"`, `block… · "mine"`, "output o · create\n    " + Hidden, "x.d[…]"} {
		if !strings.Contains(got.Text(), want) {
			t.Errorf("missing %q in\n%s", want, got.Text())
		}
	}
	if strings.Contains(got.Text(), secret) || len(got.Providers) != 0 {
		t.Error("an agent reads a secret", got.Text())
	}
	if p.Changes[0].Fields[0].After == Hidden {
		t.Error("the person's view changed too")
	}
}

func TestDiagnostics(t *testing.T) {
	output := `{"@level":"info","@message":"PRIVATE","type":"version"}
not JSON PRIVATE
{"@level":"warn","diagnostic":{"severity":"warning","summary":"PRIVATE"}}
{"@level":"error","diagnostic":{"severity":"error","summary":"reading S3 Bucket (PRIVATE)","detail":"api error AccessDenied: PRIVATE\n  on PRIVATE.tf line 1, api error PRIVATE:","address":"data.aws_s3_bucket.x[\"PRIVATE\"]","range":{"filename":"modules/a/main.tf","start":{"line":22}}}}
{"@level":"error","diagnostic":{"severity":"error","summary":"Resource precondition failed","detail":"password=hunter22\u001b[2K"}}
`
	d := Diagnostics([]byte(output))
	if got := d.ForAgent(); got != "modules/a/main.tf line 22 · data.aws_s3_bucket.x · AWS AccessDenied\nno place given" {
		t.Errorf("%q", got)
	}
	text := d.Text()
	for _, want := range []string{"reading S3 Bucket (PRIVATE)\n", "modules/a/main.tf line 22", "Resource precondition failed", mask.Text} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in %q", want, text)
		}
	}
	if strings.Contains(text, "hunter22") || strings.Contains(text, "\x1b") {
		t.Errorf("%q", text)
	}
	if len(Diagnostics(nil)) != 0 {
		t.Error("found errors in nothing")
	}
}

func TestRules(t *testing.T) {
	s := Rules()
	if !s.Valid() || len(s.Rules) != 2 || !Decide(RulePlan, nil).Valid() || !Decide(RuleApply, nil).Valid() || Decide(RuleApply, errPlan).ErrorValue() == nil {
		t.Error(s)
	}
}
