package aws

import "testing"

func TestProjectScopeWithin(t *testing.T) {
	s := Scope{Profile: "dev", Region: "us-east-1", Account: "123456789012", Cluster: "*", RoleID: "AROA12345678901234567", Preset: Metadata, Deny: "aws.iam.list-roles"}
	if !s.Within(s) {
		t.Fatal("rejected identical scope")
	}
	narrow := s
	narrow.Cluster = "staging"
	narrow.Preset = Diagnostics
	narrow.Deny += ",aws.ecs.list-services"
	if !narrow.Within(s) || s.Within(narrow) {
		t.Fatal("wrong subset relation")
	}
	list := narrow
	list.Cluster = ""
	if !list.Within(narrow) || narrow.Within(list) {
		t.Fatal("listing-only boundary")
	}
	for _, change := range []func(*Scope){
		func(c *Scope) { c.Profile = "other" },
		func(c *Scope) { c.Region = "eu-west-1" },
		func(c *Scope) { c.Account = "123456789013" },
		func(c *Scope) { c.RoleID = "" },
		func(c *Scope) { c.Deny = "aws.ecs.list-services" },
		func(c *Scope) { c.Preset = "unknown" },
	} {
		candidate := narrow
		change(&candidate)
		if candidate.Within(s) {
			t.Fatalf("accepted modified scope %+v", candidate)
		}
	}
}
