package aws

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/policy"
)

var demo = Profile{Name: "demo", Account: "123456789012", Region: "eu-central-1", RoleID: "AROAEXAMPLEEXAMPLE", Role: "ReadOnly"}

// Every command of AWS gets exactly the verdict that its class allows, and a
// refusal always says what to do.
func TestDecideEveryCommand(t *testing.T) {
	var s Settings
	count := map[Verdict]int{}
	for _, service := range commands.Services() {
		for _, c := range commands.Operations(service) {
			full, _ := commands.Lookup(strings.Fields(c.Name))
			file := slices.ContainsFunc(full.Options, func(o commands.Option) bool { return o.Name == "outfile" })
			want := Ask
			switch {
			case file, c.Class == commands.Credential, c.Class == commands.Local, c.Class == commands.Unknown:
				want = Never
			case c.Class == commands.Read:
				want = Run
			}
			got, err := s.Decide(c.Name)
			if got != want || (err == nil) != (got == Run) {
				t.Errorf("%s (%s): %d %v", c.Name, c.Class, got, err)
			}
			if got == Ask && !strings.Contains(err.Error(), "permit ask") {
				t.Error(c.Name, err)
			}
			count[got]++
			// Nobody can switch off the approval of a change or show a secret.
			if err := CanAllow(c.Name); (err == nil) != (!file && (c.Class == commands.Read || c.Class == commands.Data)) {
				t.Error("allow", c.Name, err)
			}
			if got, _ := s.With(false, []string{c.Name}).Decide(c.Name); got != Never {
				t.Error("deny", c.Name)
			}
		}
	}
	if count[Run] < 5000 || count[Ask] < 5000 || count[Never] < 100 {
		t.Error(count)
	}
}

func TestDecideNames(t *testing.T) {
	s := Settings{Allow: []string{"logs filter-log-events"}, Deny: []string{"iam list-users"}}
	for name, want := range map[string]Verdict{
		"logs filter-log-events": Run, "logs get-log-events": Ask, "iam list-users": Never, "iam list-roles": Run,
		"s3 ls": Never, "s3 cp": Never, "logs tail": Never, "ecs wait services-stable": Never, "configure set": Never, "ecs": Never, "": Never, "nothing at all": Never,
	} {
		if got, err := s.Decide(name); got != want || got != Run && err == nil {
			t.Error(name, got, err)
		}
	}
	for name, hint := range map[string]string{"s3 ls": "s3api list-buckets", "logs tail": "logs filter-log-events", "iam list-users": "permit ask allow", "s3 cp": "service operations", "ecs wait services-stable": "describe"} {
		if _, err := s.Decide(name); !strings.Contains(err.Error(), hint) {
			t.Error(name, err)
		}
	}
	for shortcut, operation := range instead {
		for _, name := range strings.Split(operation, " or ") {
			if c, n := commands.Lookup(strings.Fields(strings.TrimPrefix(name, "aws "))); n != 2 || c.Label == '-' || c.Class == commands.Unknown {
				t.Error(shortcut, "leads to", name)
			}
		}
	}
}

func TestSettings(t *testing.T) {
	s := Settings{Profiles: []Profile{demo}}
	s = s.With(true, []string{"logs filter-log-events", "ecs list-clusters", "dynamodb scan"})
	if !s.Valid() || !slices.Equal(s.Allow, []string{"dynamodb scan", "logs filter-log-events"}) {
		t.Error(s)
	}
	s = s.With(false, []string{"dynamodb scan", "ecs update-service"})
	if !s.Valid() || len(s.Allow) != 1 || !slices.Equal(s.Deny, []string{"dynamodb scan", "ecs update-service"}) {
		t.Error(s)
	}
	if s = s.With(true, []string{"dynamodb scan"}); len(s.Allow) != 2 || len(s.Deny) != 1 {
		t.Error(s)
	}
	other := demo
	other.Name = "other"
	for name, bad := range map[string]Settings{
		"two of one name": {Profiles: []Profile{demo, demo}},
		"account":         {Profiles: []Profile{{Name: "x", Account: "1", Region: "eu-central-1"}}},
		"change":          {Allow: []string{"ecs update-service"}},
		"secret":          {Allow: []string{"secretsmanager get-secret-value"}},
		"file":            {Allow: []string{"s3api get-object"}},
		"spelling":        {Deny: []string{"ecs  list-clusters"}},
	} {
		if bad.Valid() {
			t.Error(name)
		}
	}
	for _, c := range []struct {
		connected []Profile
		ask, want string
		code      string
	}{
		{nil, "", "", "refused"}, {[]Profile{demo}, "", "demo", ""}, {[]Profile{demo}, "admin", "", "refused"},
		{[]Profile{demo, other}, "", "", "usage"}, {[]Profile{demo, other}, "other", "other", ""},
	} {
		p, err := Settings{Profiles: c.connected}.Connected(c.ask)
		if p.Name != c.want || c.code == "" && err != nil || c.code != "" && policy.Code(err) != c.code {
			t.Error(c, p, err)
		}
	}
}

func TestConnectedSuggestsExistingProfile(t *testing.T) {
	sre := demo
	sre.Name = "sre"
	p, err := (Settings{Profiles: []Profile{sre}}).Connected("gamelight")
	if err == nil || p.Name != "" || !strings.Contains(err.Error(), "--profile sre") || !strings.Contains(err.Error(), sre.Account) || !strings.Contains(err.Error(), "permit ask connect gamelight") {
		t.Fatal(p, err)
	}
}

func TestCheck(t *testing.T) {
	c, err := Check(strings.Fields("ecs list-clusters --region us-east-1"))
	if err != nil || strings.Join(c.Args, " ") != "ecs list-clusters --max-items=1000" || c.Region != "us-east-1" {
		t.Error(c, err)
	}
	// A change runs exactly as written.
	if c, err = Check(strings.Fields("ecs stop-task --task x")); err != nil || strings.Join(c.Args, " ") != "ecs stop-task --task=x" {
		t.Error(c, err)
	}
	// Options never survive a mistake, but the command is still known.
	if c, err = Check(strings.Fields("ssm put-parameter --name x --valu hunter2")); err == nil || c.Name != "ssm put-parameter" || c.Args != nil {
		t.Error(c, err)
	}
}

func TestMasked(t *testing.T) {
	c := Command{Masks: []string{"taskDefinition.containerDefinitions[].environment"}}
	out, err := c.Masked([]byte(`{"taskDefinition":{"revision":12345678901234567890,"containerDefinitions":[{"image":"<a>","environment":[{"name":"MODE","value":"x"}]}]},"nextToken":"more"}`))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]json.RawMessage
	if json.Unmarshal(out, &got) != nil || strings.Contains(string(out), `"x"`) || !strings.Contains(string(out), "MODE") || !strings.Contains(string(out), "<a>") || !strings.Contains(string(out), "12345678901234567890") {
		t.Errorf("%s", out)
	}
	if string(got["_permitTruncated"]) != "true" || string(got["_permitMasked"]) != `["taskDefinition.containerDefinitions[].environment"]` {
		t.Errorf("%s", out)
	}
	if out, err := c.Masked([]byte("\n")); err != nil || string(out) != "{}" {
		t.Error(string(out), err)
	}
	for _, bad := range []string{"[]", "text", `{"a":1} {}`} {
		if _, err := c.Masked([]byte(bad)); err == nil {
			t.Error(bad)
		}
	}
}
