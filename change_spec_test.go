package main

import (
	"strings"
	"testing"
)

func TestChangeSpec(t *testing.T) {
	for _, proposal := range []string{
		"kube api replicas=0\nkube events restart\necs worker desired=3\necs proxy task=proxy:10",
		"kube api image:web=ghcr.io/a/b:1.2.3 replicas=4\necs db desired=0 restart",
		"kube web replicas=100 image:web=127.0.0.1:5000/backend@sha256:" + strings.Repeat("a", 64),
		"ecs worker desired=3 task=task:100",
		"kube web image:web=nginx:1",
	} {
		got, err := parseProposal(proposal)
		if err != nil || len(got) != strings.Count(proposal, "\n")+1 {
			t.Errorf("%q: %v %v", proposal, got, err)
		}
	}
	for _, proposal := range []string{
		"", "  \n", "kube", "kubectl patch deployment/foo", "aws ecs update-service",
		"kube api", "kube api restart restart", "kube api replicas=1 replicas=2",
		"kube api replicas=01", "kube api replicas=-1", "kube api replicas=101",
		"kube api replicas=+1", "kube api replicas=1.0", "kube api restart=1",
		"kube api replicas=2\nkube api restart", "kube api restart --namespace=foreign",
		"kube ../api restart", "kube api?x restart", "kube api image:=-", "kube api image:web=api",
		"kube api image:web=api:latest", "kube api image:web=api@sha256:abc", "kube api image:web=api:1 restart",
		"kube api image:web=//repo:tag", "kube api image:web=api:1;exit", "kube api image:a=x:1 image:b=x:2",
		"kube api restart\nsudo ls /", "kube api restart\x1b", "kube api restart\x00",
		"ecs --profile restart", "ecs x desired=1000", "ecs x desired=", "ecs x replicas=1",
		"ecs x task=x", "ecs x task=x:0", "ecs x task=x:1 restart", "ecs x task=arn:aws:ecs:x:2",
		"ecs x task=web:1 task=web:2", "ecs x task=:1", "ecs x desired=2;echo", "ecs x desired=1 --force-new-deployment",
		"ecs x task=task:2\necs x desired=2", strings.Repeat(" ", maxProposalBytes) + "kube test restart",
		"ecs a restart\necs b restart\necs c restart\necs d restart\necs e restart\necs f restart\necs g restart\necs h restart\necs i restart",
	} {
		if _, err := parseProposal(proposal); err == nil {
			t.Errorf("accepted %q", proposal)
		}
	}
}

func TestChangeScope(t *testing.T) {
	s := testScope
	if _, err := pinECS(s, "demo"); err == nil {
		t.Fatal("unbound AWS role")
	}
	s.RoleID = "AROA12345678901234567"
	for _, name := range []string{"", "*", "other", "--debug"} {
		if _, err := pinECS(s, name); err == nil {
			t.Error(name)
		}
	}
	s.Cluster = ""
	if _, err := pinECS(s, "demo"); err == nil {
		t.Fatal("listing-only scope widened")
	}
	s.Cluster = "*"
	if got, err := pinECS(s, "shop"); err != nil || got.Cluster != "shop" || s.Cluster != "*" {
		t.Fatal(got, err)
	}
	for _, line := range []string{"sh", "--ecs * sh", "--ecs a --ecs b sh", "--kubectl x --kubectl y sh", "--kubectl ../a sh", "--ecs a codex --sandbox danger-full-access"} {
		if err := launchChanges(t.TempDir(), t.TempDir(), strings.Fields(line)); err == nil {
			t.Fatal(line)
		}
	}
}
