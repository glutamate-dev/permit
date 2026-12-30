package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/guide"
	"github.com/glutamate-dev/permit/internal/request"
	"github.com/glutamate-dev/permit/internal/store"
)

const family = "attribution_gateway"
const taskPrefix = "arn:aws:ecs:eu-central-1:123456789012:task-definition/" + family + ":"

func taskFixture(revision int, image, mode string) string {
	return fmt.Sprintf(`{
	"taskDefinition":{
		"taskDefinitionArn":"%s%d","family":%q,"revision":%d,"status":"ACTIVE",
		"registeredBy":"private-caller","registeredAt":"2025-01-02","requiresAttributes":[{}],
		"taskRoleArn":"role","networkMode":"awsvpc","runtimePlatform":{"cpuArchitecture":"ARM64"},
		"containerDefinitions":[
			{"name":"web","image":%q,
			"environment":[{"name":"MODE","value":%q},{"name":"INTERNAL","value":"PLAINTEXT-COPIED"}],
			"repositoryCredentials":{"credentialsParameter":"private-repository"},
			"secrets":[{"name":"DB","valueFrom":"arn:aws:ssm:eu-central-1:123456789012:parameter/db"}]},
			{"name":"sidecar","image":"sidecar","environment":[{"name":"MODE","value":"private-sidecar"}]}
		],"volumes":[],"compatibilities":["EC2"]
	},
	"tags":[{"key":"name","value":"tagged"}]
}`, taskPrefix, revision, family, revision, image, mode)
}

func TestEditTask(t *testing.T) {
	for _, test := range []struct{ field, value, image, mode string }{
		{"--image", "app:v2", "app:v2", "private-mode"},
		{"--env", "MODE=new-mode", "app:v1", "new-mode"},
	} {
		t.Run(test.field, func(t *testing.T) {
			w := changeWorld(t)
			w.set("source", taskFixture(41, "app:v1", "private-mode"))
			want := taskFixture(42, test.image, test.mode)
			w.set("new-revision", want)
			r := w.ask(askSteps([]string{"edit-task", family + ":41", "--container", "web", test.field, test.value})...)
			if w.output("body") != "" || w.output("writes") != "" {
				t.Fatal("sent the private task for validation")
			}
			if !strings.Contains(r.Steps[0].Preview.Subject, taskPrefix+"41") {
				t.Error("did not pin revision", r)
			}
			done := w.approve(r)
			if done.Status != request.Done || string(w.view(r.ID).Result) != `{"taskDefinitionArn":"`+taskPrefix+`42"}` {
				t.Fatal(done.Answer, string(done.Result))
			}
			if w.output("writes") != "ecs register-task-definition --cli-input-json file:///dev/stdin\n" {
				t.Error(w.output("writes"))
			}
			// Compare every field AWS accepted, including the other container,
			// tags and the unmasked environment. No output-only metadata.
			var expected struct {
				TaskDefinition map[string]any
				Tags           []any
			}
			var got map[string]any
			if json.Unmarshal([]byte(want), &expected) != nil || json.Unmarshal([]byte(w.output("body")), &got) != nil {
				t.Fatal("invalid task")
			}
			for _, key := range []string{"taskDefinitionArn", "revision", "status", "registeredAt", "registeredBy", "requiresAttributes", "compatibilities"} {
				delete(expected.TaskDefinition, key)
			}
			expected.TaskDefinition["tags"] = expected.Tags
			if !reflect.DeepEqual(got, expected.TaskDefinition) {
				t.Error("copied different settings", got)
			}
			raw, _ := json.Marshal(done)
			surfaces := string(raw) + w.calls() + w.history() + guide.Title(r)
			for _, private := range []string{"private-mode", "PLAINTEXT-COPIED", "private-sidecar", "private-caller", "private-repository"} {
				if strings.Contains(surfaces, private) {
					t.Errorf("private text leaked: %s", private)
				}
			}
			if strings.Contains(w.history(), "new-mode") {
				t.Error("environment value in history")
			}
		})
	}
}

func TestEditTaskRefusals(t *testing.T) {
	w := changeWorld(t)
	source := taskFixture(41, "app:v1", "private-mode")
	w.set("source", source)
	edit := []string{"edit-task", family + ":41", "--container", "web"}
	for _, opts := range [][]string{
		{}, {"--env", "[masked by Permit]"}, {"--env", "MODE=[masked by Permit]"}, {"--env", "DB=cleartext"},
		{"--image", "app:v2", "--env", "MODE=debug"}, {"--image", "x", "--container", "other"},
		{"--image", "file:///tmp/x"}, {"--image", "bad image"}, {"--image", "app@sha256:short"},
		{"--image", "x", "--endpoint-url", "evil"}, {"--image", "x", "--profile", "missing"},
	} {
		if _, err := w.agent(askSteps(append(edit, opts...))...); err == nil {
			t.Error("accepted", opts)
		}
	}
	args := askSteps(append(edit, "--image", "app:v2"))
	for _, input := range []string{
		taskFixture(40, "app:v1", "private-mode"),
		strings.Replace(source, `"name":"web"`, `"name":"other"`, 1),
		strings.Replace(source, `"volumes":[]`, `"newUnrecognizedSetting":true`, 1),
	} {
		w.set("source", input)
		if _, err := w.agent(args...); err == nil {
			t.Error("copied wrong revision, missing container or unsupported field")
		}
	}
	if w.notified.Load() != 0 {
		t.Error("showed an invalid edit")
	}
	w.set("source", source)
	stale := w.ask(args...)
	w.set("source", strings.Replace(source, "PLAINTEXT-COPIED", "changed-privately", 1))
	if got := w.approve(stale); got.Status != request.Failed || w.output("writes") != "" {
		t.Error("ran with changed hidden values", got)
	}
	w.set("source", source)
	w.set("bad-task", "")
	failed := w.approve(w.ask(args...))
	if failed.Status != request.Failed || !strings.Contains(failed.Answer, "ClientException") || strings.Contains(failed.Answer, "PLAINTEXT-COPIED") {
		t.Fatal(failed)
	}
	for _, op := range []string{"ecs describe-task-definition", "ecs register-task-definition"} {
		w.Update(func(s *store.Settings) error { s.Deny = []string{op}; return nil })
		if _, err := w.agent(args...); err == nil {
			t.Error("ignored policy", op)
		}
	}
}

func TestScaleService(t *testing.T) {
	w := changeWorld(t)
	args := askSteps([]string{"aws", "ecs", "update-service", "--cluster", "main", "--service", "api", "--desired-count", "4"})
	w.set("service", `{"services":[],"failures":[{"reason":"MISSING"}]}`)
	if _, err := w.agent(args...); err == nil || w.notified.Load() != 0 {
		t.Error("missing service sent for approval")
	}
	service := `{"services":[{"serviceName":"api","serviceArn":"arn:aws:ecs:eu-central-1:123456789012:service/main/api","taskDefinition":"` + taskPrefix + `41","status":"ACTIVE","desiredCount":2}]}`
	w.set("service", service)
	r := w.ask(args...)
	if !strings.Contains(r.Steps[0].Preview.Lines[0], "2 → 4") {
		t.Fatal(r.Steps[0].Preview)
	}
	done := w.approve(r)
	if done.Status != request.Done || !strings.Contains(w.output("service"), `"desiredCount":4`) {
		t.Fatal(done)
	}
	undo := w.ask("undo", r.ID, "1", "--reason=restore")
	if got := w.approve(undo); got.Status != request.Done || w.output("service") != service {
		t.Error(got)
	}
}

func TestDeployOnlyTheVerifiedRevision(t *testing.T) {
	w := changeWorld(t)
	edit := []string{"edit-task", family + ":41", "--container", "web", "--image", "app:v2"}
	deploy := []string{"aws", "ecs", "update-service", "--cluster", "main", "--service", "api", "--task-definition", "@previous"}
	w.set("source", taskFixture(41, "app:v1", "private-mode"))
	w.set("new-revision", taskFixture(42, "app:v2", "private-mode"))
	service := `{"services":[{"serviceName":"api","serviceArn":"arn:aws:ecs:eu-central-1:123456789012:service/main/api","taskDefinition":"` + taskPrefix + `41","status":"ACTIVE","desiredCount":2}]}`
	w.set("service", service)
	for _, args := range [][]string{askSteps(deploy), askSteps(stopStep("first"), deploy), askSteps(edit, stopStep("between"), deploy), askSteps(edit, append(deploy, "--force-new-deployment"))} {
		if _, err := w.agent(args...); err == nil {
			t.Error("unsafe link", args)
		}
	}
	r := w.ask(askSteps(edit, deploy)...)
	if !strings.Contains(r.Steps[1].Preview.Lines[0], "verified revision") || w.output("writes") != "" {
		t.Fatal(r)
	}
	r.Selected = []int{2}
	if _, err := w.Approve(context.Background(), r, aws.Profile{}); err == nil || w.output("writes") != "" {
		t.Fatal("approved a service update with no source")
	}
	r.Selected = nil
	done := w.approve(r)
	if done.Status != request.Done || !strings.Contains(w.output("writes"), "--task-definition="+taskPrefix+"42") ||
		strings.Contains(w.output("writes"), "@previous") || !strings.Contains(done.Answer, "permit undo") {
		t.Fatal(done.Answer, w.output("writes"))
	}
	if !reflect.DeepEqual(done.Steps[1].Args, r.Steps[1].Args) || !reflect.DeepEqual(done.Steps[1].Preview, r.Steps[1].Preview) {
		t.Fatal("changed the original review")
	}
	reverse := w.ask("undo", r.ID, "--reason=restore")
	if got := w.approve(reverse); got.Status != request.Done || w.output("service") != service {
		t.Fatal("did not restore the old service revision", got)
	}
	w.set("writes", "")
	w.set("new-revision", strings.ReplaceAll(taskFixture(42, "app:v2", "private-mode"), taskPrefix, "arn:aws:ecs:eu-central-1:123456789012:task-definition/other:"))
	bad := w.approve(w.ask(askSteps(edit, deploy)...))
	if bad.Status != request.Unclear || strings.Contains(w.output("writes"), "update-service") {
		t.Fatal("deployed an unexpected task definition", bad.Answer)
	}
}
