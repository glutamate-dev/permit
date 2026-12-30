package changes

import (
	"strings"
	"testing"
)

func TestChangeSpec(t *testing.T) {
	for _, proposal := range []string{
		"ecs api desired=0\necs events restart\necs worker desired=3\necs proxy task=proxy:10",
		"ecs db desired=0 restart",
		"ecs worker desired=3 task=task:100",
		"ecs web desired=100",
	} {
		got, err := ParseProposal(proposal)
		if err != nil || len(got) != strings.Count(proposal, "\n")+1 {
			t.Errorf("%q: %v %v", proposal, got, err)
		}
	}
	for _, proposal := range []string{
		"", "  \n", "ecs", "kube api restart", "aws ecs update-service", "ecs update-service --service x",
		"ecs api", "ecs api restart restart", "ecs api desired=1 desired=2",
		"ecs api desired=01", "ecs api desired=-1", "ecs api desired=101",
		"ecs api desired=+1", "ecs api desired=1.0", "ecs api restart=1",
		"ecs api desired=2\necs api restart", "ecs api restart --cluster=foreign",
		"ecs ../api restart", "ecs api?x restart", "ecs api image:web=api:v1",
		"ecs api restart\nsudo ls /", "ecs api restart\x1b", "ecs api restart\x00",
		"ecs --profile restart", "ecs x desired=1000", "ecs x desired=", "ecs x replicas=1",
		"ecs x task=x", "ecs x task=x:0", "ecs x task=x:1 restart", "ecs x task=arn:aws:ecs:x:2",
		"ecs x task=web:1 task=web:2", "ecs x task=:1", "ecs x desired=2;echo", "ecs x desired=1 --force-new-deployment",
		"ecs x task=task:2\necs x desired=2", strings.Repeat(" ", MaxProposalBytes) + "ecs test restart",
		"ecs a restart\necs b restart\necs c restart\necs d restart\necs e restart\necs f restart\necs g restart\necs h restart\necs i restart",
	} {
		if _, err := ParseProposal(proposal); err == nil {
			t.Errorf("accepted %q", proposal)
		}
	}
}
