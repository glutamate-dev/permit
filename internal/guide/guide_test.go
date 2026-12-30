package guide

import (
	"slices"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/request"
	"github.com/glutamate-dev/permit/internal/tofu"
)

// What the guide says about a command is what Permit decides.
func TestExamplesAreTrue(t *testing.T) {
	var s aws.Settings
	for want, names := range map[aws.Verdict][]string{aws.Run: runs, aws.Ask: slices.Concat(content, changes), aws.Never: never} {
		for _, name := range names {
			if got, _ := s.Decide(name); got != want {
				t.Errorf("the guide is wrong about %s: %d", name, got)
			}
		}
	}
	for _, name := range content {
		if err := aws.CanAllow(name); err != nil {
			t.Error(err)
		}
	}
	// Commands inside the texts.
	for _, text := range []string{Start("claude"), Start("codex"), Full(s, nil, nil)} {
		for _, name := range []string{"ecs list-clusters", "ecs update-service", "logs filter-log-events"} {
			if got, _ := s.Decide(name); strings.Contains(text, name) && got == aws.Never {
				t.Error(name)
			}
		}
		if strings.Contains(text, "—") {
			t.Error("dash in", text)
		}
	}
}

func TestStart(t *testing.T) {
	claude, codex := Start("claude"), Start("codex")
	for _, want := range []string{"permit guide", "permit ask --reason", "permit plan", "permit wait", "~/.aws"} {
		if !strings.Contains(claude, want) || !strings.Contains(codex, want) {
			t.Error(want)
		}
	}
	if !strings.Contains(codex, "with_additional_permissions") || strings.Contains(claude, "with_additional_permissions") {
		t.Error("only Codex needs to ask for the network in this way")
	}
	if len(claude) > 2000 || len(codex) > 2500 {
		t.Error("too long for every session", len(claude), len(codex))
	}
}

func TestFull(t *testing.T) {
	s := aws.Settings{Allow: []string{"dynamodb scan"}, Deny: []string{"iam list-users"}, Profiles: []aws.Profile{{Name: "demo", Account: "123456789012", Region: "eu-central-1", Role: "ReadOnly"}}}
	text := Full(s, []string{"admin", "demo"}, []request.Request{{ID: "ap-abcdefgh", Kind: request.Connect, Profile: "admin"}})
	for _, want := range []string{"demo · account 123456789012 · eu-central-1 · role ReadOnly", "Also on this Mac: admin\n", "permit ask connect admin",
		"Allowed by the person: aws dynamodb scan", "Switched off by the person: aws iam list-users", "ap-abcdefgh · connect the profile admin"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	if text := Full(aws.Settings{}, []string{"a"}, nil); !strings.Contains(text, "none yet") || !strings.Contains(text, "permit ask connect a") {
		t.Error(text)
	}
}

func TestTitle(t *testing.T) {
	place := request.Place{Root: "/x", Target: tofu.Target{Dir: "infra"}}
	for want, r := range map[string]request.Request{
		"disconnect the profile demo":                     {Kind: request.Disconnect, Profile: "demo"},
		"allow aws dynamodb scan":                         {Kind: request.Allow, Names: []string{"dynamodb scan"}},
		"switch off aws iam list-users":                   {Kind: request.Deny, Names: []string{"iam list-users"}},
		"use the OpenTofu directory infra":                {Kind: request.Directory, Place: &place},
		"OpenTofu plan for infra":                         {Kind: request.Plan, Changes: &request.Changes{Place: place}},
		`aws ecs stop-task --task=a "--reason=two words"`: {Kind: request.Command, Args: []string{"ecs", "stop-task", "--task=a", "--reason=two words"}},
	} {
		if got := Title(r); got != want {
			t.Errorf("%q", got)
		}
	}
}

func TestLineHidesSecrets(t *testing.T) {
	for _, args := range [][]string{
		{"rds", "modify-db-instance", "--master-user-password=hunter22"},
		{"rds", "modify-db-instance", "--master-user-password", "hunter22"},
		{"ecs", "run-task", `--overrides={"environment":[{"name":"DB_PASSWORD","value":"hunter22"}]}`},
		{"ec2", "run-instances", "--user-data=hunter22"},
	} {
		if got := Line(args); strings.Contains(got, "hunter22") || !strings.Contains(got, "[masked") {
			t.Error(got)
		}
	}
	if got := Line([]string{"a", "x\x1b[2J\u202e"}); got != `aws a "x\x1b[2J\u202e"` {
		t.Error(got)
	}
	if got := Line([]string{strings.Repeat("a", 5000)}); len(got) > 600 {
		t.Error(len(got))
	}
	if got := Escape("a\x1b\nb\u202e"); got != "a\\u001b\nb\\u202e" {
		t.Errorf("%q", got)
	}
}
