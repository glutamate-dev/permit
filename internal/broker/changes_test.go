package broker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/request"
	"github.com/glutamate-dev/permit/internal/store"
)

// The fake reads fixtures for each resource. Only a signed change can update
// the fixtures. Tests can lose the answer separately from losing the change.
const changeCLI = `#!/bin/sh
cd "$(dirname "$0")" || exit 1
echo "$*" >> calls
case "$*" in
*--no-sign-request*) echo 'Could not connect' >&2; exit 255 ;;
*get-caller-identity*) cat identity; exit ;;
esac
[ "$1" = --profile ] || exit 1
shift 9
fail() { echo "An error occurred ($1) when calling the $2 operation: $3" >&2; exit 254; }
case "$1 $2" in
"elbv2 describe-target-groups")
  name=$(basename "$(dirname "$4")")
  if [ -f "deleted-$name" ]; then
    [ -f lost-read ] && exit 255
    fail TargetGroupNotFound DescribeTargetGroups 'does not exist'
  fi
  [ -f "group-$name" ] || fail ValidationError DescribeTargetGroups "bad target group $name password=hunter22"
  cat "group-$name"; exit ;;
"elbv2 describe-target-health")
  name=$(basename "$(dirname "${3#*=}")")
  cat "health-$name"; exit ;;
"elbv2 describe-rules")
  id=$(basename "$4")
  [ -f "rule-$id" ] || fail RuleNotFound DescribeRules 'missing rule'
  cat "rule-$id"; exit ;;
"elbv2 describe-listeners")
  cat listener; exit ;;
"ecs describe-task-definition")
  case "$3" in
   *:42) cat new-revision ;;
   *) cat source ;;
  esac; exit ;;
"ecs describe-services")
  cat service; exit ;;
esac
[ "$AWS_MAX_ATTEMPTS" = 1 ] || exit 255
echo "$*" >> writes
case "$1 $2" in
"elbv2 modify-rule")
  arn=${3#*=}
  id=$(basename "$arn")
  case "$4" in
    --actions) actions=$5 ;;
    *) actions=$(echo "$4" | cut -d= -f2-) ;;
  esac
  sed "s@\"Actions\":.*@\"Actions\":$actions}]}@" "rule-$id" > pending && mv pending "rule-$id"
  echo '{}' ;;
"elbv2 delete-rule")
  id=$(basename "${3#*=}")
  mv "rule-$id" "deleted-rule-$id" || exit 255
  echo '{}' ;;
"elbv2 modify-listener")
  case "$5" in
    Type=forward,TargetGroupArn=*) group=$(echo "$5" | cut -d= -f3)
      actions=$(printf '[{"Type":"forward","TargetGroupArn":"%s","ForwardConfig":{"TargetGroups":[{"TargetGroupArn":"%s","Weight":1}]}}]' "$group" "$group") ;;
    *) actions=$5 ;;
  esac
  sed "s@\"DefaultActions\":.*@\"DefaultActions\":$actions}]}@" listener > pending && mv pending listener
  echo '{}' ;;
"elbv2 delete-target-group")
  name=$(basename "$(dirname "${3#*=}")")
  if [ -e in-use ]; then
    rm in-use
    fail ResourceInUse DeleteTargetGroup 'referenced by a listener'
  fi
  [ -e denied ] && fail AccessDenied DeleteTargetGroup 'User: arn:aws:sts::123456789012:assumed-role/demo/person@example.com is not authorized'
  touch "deleted-$name"
  [ -e lost ] && exit 255
  echo '{}' ;;
"ecs register-task-definition")
  [ "$3" = --cli-input-json ] && [ "$4" = file:///dev/stdin ] || exit 255
  cat > body
  [ -e bad-task ] && fail ClientException RegisterTaskDefinition 'private value PLAINTEXT-COPIED'
  cat new-revision ;;
"ecs update-service")
  for arg in "$@"; do case "$arg" in
    --desired-count=*) n=$(echo "$arg" | cut -d= -f2-); sed "s/\"desiredCount\":[0-9]*/\"desiredCount\":$n/" service > pending && mv pending service ;;
    --task-definition=*) arn=$(echo "$arg" | cut -d= -f2-); sed "s|\"taskDefinition\":\"[^\"]*\"|\"taskDefinition\":\"$arn\"|" service > pending && mv pending service ;;
  esac; done
  echo '{}' ;;
"ecs run-task")
  echo '{"tasks":[{"name":"first"}],"failures":[{"reason":"insufficient capacity","password":"hunter22"}]}' ;;
"ecs stop-task")
  case "$*" in
    *--task=refused*) fail ValidationError StopTask 'unknown task' ;;
    *--task=lost*) exit 255 ;;
    *--task=history*) mv ../.permit/state/history ../.permit/state/hidden ;;
  esac
  echo '{"worked":true,"password":"hunter22"}' ;;
*) exit 255 ;;
esac
exit 0
`

func changeWorld(t *testing.T) world {
	t.Helper()
	w := setup(t)
	w.set("aws", changeCLI)
	return w
}

func (w world) output(name string) string {
	data, _ := os.ReadFile(filepath.Join(w.dir, name))
	return string(data)
}

func askSteps(steps ...[]string) []string {
	args := []string{"ask", "--reason", "Remove unused target groups"}
	for _, step := range steps {
		args = append(append(args, "--"), step...)
	}
	return args
}

func stopStep(name string) []string {
	return []string{"aws", "ecs", "stop-task", "--task", name}
}

func TestOrderedSelection(t *testing.T) {
	w := changeWorld(t)
	args := askSteps(stopStep("a"), stopStep("b"), stopStep("c"))
	r := w.ask(args...)
	if again := w.ask(args...); r.ID != again.ID || w.notified.Load() != 1 {
		t.Fatal("duplicate request", again.ID, w.notified.Load())
	}
	if r.Kind != request.ChangeSet || len(r.Steps) != 3 || w.output("writes") != "" {
		t.Fatal(r)
	}
	for _, sel := range [][]int{{}, {0}, {-1}, {4}, {2, 2}, {2, 1}} {
		bad := r
		bad.Selected = sel
		if _, err := w.Approve(context.Background(), bad, aws.Profile{}); err == nil {
			t.Fatal("invalid selection", sel)
		}
	}
	other := r
	other.Steps = append(slices.Clone(r.Steps), r.Steps[0])
	if _, err := w.Approve(context.Background(), other, aws.Profile{}); err == nil {
		t.Fatal("accepted a different set")
	}
	if _, err := w.Handle(context.Background(), ipc.Request{Agent: "you", Args: []string{"approve", r.ID, "1,3"}}); err == nil {
		t.Fatal("approved via IPC")
	}
	r.Selected = []int{1, 3}
	done := w.approve(r)
	if done.Status != request.Done || done.Steps[1].Status != request.Skipped || w.output("writes") != "ecs stop-task --task=a\necs stop-task --task=c\n" {
		t.Fatal(done, w.output("writes"))
	}
	v := w.view(r.ID)
	if !strings.Contains(string(v.Result), "skipped") || strings.Contains(string(v.Result), "hunter22") || !strings.Contains(string(v.Result), "worked") {
		t.Error(v)
	}
	history := w.history()
	if strings.Contains(history, "--task=b") || strings.Contains(history, "hunter22") || !strings.Contains(history, "--task=c") || strings.Count(history, `"kind":"approved"`) != 1 {
		t.Error(history)
	}
	if _, err := w.Approve(context.Background(), r, aws.Profile{}); err == nil {
		t.Error("ran twice")
	}
}

func TestSetStops(t *testing.T) {
	for name, want := range map[string]request.Status{"refused": request.Failed, "lost": request.Unclear, "history": request.Failed} {
		t.Run(name, func(t *testing.T) {
			w := changeWorld(t)
			r := w.ask(askSteps(stopStep("first"), stopStep(name), stopStep("last"))...)
			got, err := w.Approve(context.Background(), r, aws.Profile{})
			if (name == "history") != errors.Is(err, store.ErrHistory) || got.Status != want || got.Steps[0].Status != request.Done || got.Steps[2].Status != "" {
				t.Fatal(got, err)
			}
			if strings.Contains(got.Answer, "Nothing was changed") || !strings.Contains(string(got.Result), "not run") ||
				w.output("writes") != "ecs stop-task --task=first\necs stop-task --task="+name+"\n" {
				t.Error(got.Answer, string(got.Result), w.output("writes"))
			}
		})
	}
}

func TestSetStopsOnPartialSuccess(t *testing.T) {
	w := changeWorld(t)
	run := []string{"aws", "ecs", "run-task", "--task-definition", "demo:3", "--count", "2"}
	r := w.ask(askSteps(run, stopStep("last"))...)
	done := w.approve(r)
	if done.Status != request.Unclear || !strings.Contains(string(done.Result), "insufficient capacity") ||
		strings.Contains(string(done.Result), "hunter22") || strings.Contains(w.output("writes"), "stop-task") {
		t.Fatal(done.Answer, string(done.Result), w.output("writes"))
	}
}

func TestSetPreflightRefuses(t *testing.T) {
	w := changeWorld(t)
	for _, bad := range [][]string{
		{"aws", "ecs", "list-clusters"},
		{"aws", "logs", "filter-log-events", "--log-group-name", "x"},
		{"aws", "secretsmanager", "get-secret-value", "--secret-id", "secret"},
		{"aws", "ecs", "stop-task", "--task", "x", "--profile", "missing"},
		{"aws", "ecs", "stop-task", "--task", "x", "--region", "us-east-1"},
		{"aws", "ecs", "stop-task", "--task", "file:///tmp/no"},
		{"aws", "ecs", "stop-task", "--task", "[masked by Permit]"},
		{"aws", "ecs", "stop-task", "--endpoint-url", "x"},
		{"allow", "iam list-users"}, {"approve", "all"}, {},
	} {
		if _, err := w.agent(askSteps(stopStep("a"), bad)...); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	var tooMany [][]string
	for range request.MaxSteps + 1 {
		tooMany = append(tooMany, stopStep("first"))
	}
	if _, err := w.agent(askSteps(tooMany...)...); err == nil {
		t.Error("no step limit")
	}
	if w.calls() != "" || w.notified.Load() != 0 {
		t.Fatal("ran before validating the entire set")
	}
	if _, err := w.agent(askSteps(stopStep("first"), deleteStep("broken"))...); err == nil || !strings.Contains(err.Error(), "Step 2") ||
		!strings.Contains(err.Error(), "bad target group broken") || strings.Contains(err.Error(), "hunter22") {
		t.Fatal(err)
	}
	if waiting, _ := w.Waiting(); len(waiting) > 0 || w.notified.Load() != 0 || w.output("writes") != "" {
		t.Fatal(waiting)
	}
}

func TestPendingAndWithdraw(t *testing.T) {
	w := changeWorld(t)
	r := w.ask(askSteps(stopStep("a"), stopStep("b"))...)
	read := w.ask("ask", "--reason=incident", "--", "aws", "logs", "filter-log-events", "--log-group-name", "private-option")
	if out, err := w.agent("list"); err != nil || !strings.Contains(out, r.ID) || !strings.Contains(out, read.ID) || strings.Contains(out, "private-option") {
		t.Error(out, err)
	}
	if _, err := w.agent("withdraw", r.ID); err != nil {
		t.Fatal(err)
	}
	if v := w.view(r.ID); v.Status != request.Withdrawn || !v.Status.Over() {
		t.Error(v)
	}
	if _, err := w.Approve(context.Background(), r, aws.Profile{}); err == nil || w.output("writes") != "" {
		t.Fatal("approved after withdrawal")
	}
	if _, err := w.agent("withdraw", r.ID); err == nil {
		t.Error("withdrew twice")
	}
	if out, err := w.agent("list"); err != nil || strings.Contains(out, r.ID) || !strings.Contains(out, read.ID) {
		t.Error(out, err)
	}
	w.approve(read)
	if strings.Contains(w.history(), "private-option") || !strings.Contains(w.history(), "withdrawn") {
		t.Error(w.history())
	}
}

func TestWithdrawalAndApprovalRace(t *testing.T) {
	w := changeWorld(t)
	r := w.ask(askSteps(stopStep("one"), stopStep("two"))...)
	var wg sync.WaitGroup
	wg.Add(2)
	var decline, approve error
	go func() { defer wg.Done(); _, decline = w.agent("withdraw", r.ID) }()
	go func() { defer wg.Done(); _, approve = w.Approve(context.Background(), r, aws.Profile{}) }()
	wg.Wait()
	if (decline == nil) == (approve == nil) || (approve == nil) != (w.output("writes") != "") {
		t.Error(decline, approve, w.output("writes"))
	}
}

const elbARN = "arn:aws:elasticloadbalancing:eu-central-1:123456789012:"

func groupARN(name string) string { return elbARN + "targetgroup/" + name + "/1111111111111111" }
func ruleARN(id string) string    { return elbARN + "listener-rule/app/demo/lb/id/" + id }

func deleteStep(name string) []string {
	return []string{"aws", "elbv2", "delete-target-group", "--target-group-arn", groupARN(name)}
}

func (w world) groupFixture(name string, healthy int) {
	w.set("group-"+name, fmt.Sprintf(`{"TargetGroups":[{"TargetGroupArn":%q,"TargetGroupName":%q}]}`, groupARN(name), name))
	var targets []string
	for n := range healthy {
		targets = append(targets, fmt.Sprintf(`{"Target":{"Id":"i-%d"},"TargetHealth":{"State":"healthy"}}`, n))
	}
	w.set("health-"+name, `{"TargetHealthDescriptions":[`+strings.Join(targets, ",")+`]}`)
}

func (w world) routeFixture(id, old, newName string) []string {
	before := fmt.Sprintf(`[{"Type":"forward","ForwardConfig":{"TargetGroups":[{"TargetGroupArn":%q,"Weight":0},{"TargetGroupArn":%q,"Weight":100}]}}]`, groupARN(old), groupARN(newName))
	w.set("rule-"+id, fmt.Sprintf(`{"Rules":[{"RuleArn":%q,"Conditions":[{"Field":"path-pattern","Values":["/playout/*"]}],"Actions":%s}]}`, ruleARN(id), before))
	newActions := fmt.Sprintf(`[{"Type":"forward","ForwardConfig":{"TargetGroups":[{"TargetGroupArn":%q,"Weight":100}]}}]`, groupARN(newName))
	return []string{"aws", "elbv2", "modify-rule", "--rule-arn", ruleARN(id), "--actions", newActions}
}

func TestFifteenStepCleanup(t *testing.T) {
	w := changeWorld(t)
	w.groupFixture("active", 7)
	var steps [][]string
	for n := range 4 {
		steps = append(steps, w.routeFixture(fmt.Sprint(n), fmt.Sprintf("old%d", n), "active"))
	}
	for n := range 11 {
		name := fmt.Sprintf("old%d", n)
		w.groupFixture(name, 0)
		steps = append(steps, deleteStep(name))
	}
	r := w.ask(askSteps(steps...)...)
	if w.notified.Load() != 1 || len(r.Steps) != 15 || w.output("writes") != "" {
		t.Fatal("expected one review before any writes")
	}
	first := r.Steps[0].Preview
	if first == nil || first.Subject != "route /playout/*" || len(first.Lines) != 2 || !strings.Contains(first.Lines[0], "100% · 7 healthy") || !strings.Contains(first.Lines[1], "0% · no targets") || !strings.HasPrefix(first.Lines[1], "-") {
		t.Fatal(first)
	}
	if last := r.Steps[14].Preview; last == nil || last.Subject != "target group old10 · no targets" || last.Undo != nil {
		t.Fatal(last)
	}
	done := w.approve(r)
	if done.Status != request.Done || strings.Count(w.output("writes"), "\n") != 15 || strings.Contains(done.Answer, "permit undo") {
		t.Fatal(done.Answer, w.output("writes"))
	}
	for n, step := range done.Steps {
		if step.Status != request.Done {
			t.Errorf("step %d: %s", n+1, step.Status)
		}
	}
	if strings.Contains(w.history(), "no targets") || strings.Contains(w.history(), "7 healthy") {
		t.Error("saved responses in history")
	}
}

func TestAllMisspelledNamesReportedTogether(t *testing.T) {
	w := changeWorld(t)
	var steps [][]string
	for n := range 8 {
		steps = append(steps, deleteStep(fmt.Sprintf("missing-%d", n)))
	}
	_, err := w.agent(askSteps(steps...)...)
	if err == nil || w.notified.Load() != 0 || strings.Contains(err.Error(), "hunter22") {
		t.Fatal(err)
	}
	for n := range 8 {
		if !strings.Contains(err.Error(), fmt.Sprintf("Step %d.", n+1)) || !strings.Contains(err.Error(), fmt.Sprintf("missing-%d", n)) {
			t.Error(err)
		}
	}
}

func TestRouteUndo(t *testing.T) {
	w := changeWorld(t)
	w.groupFixture("old", 0)
	w.groupFixture("new", 7)
	r := w.ask(askSteps(w.routeFixture("1", "old", "new"))...)
	if done := w.approve(r); done.Status != request.Done || !strings.Contains(done.Answer, "permit undo "+r.ID) {
		t.Fatal(done)
	}
	reverse := w.ask("undo", r.ID, "--reason", "Restore previous weights")
	if reverse.ID == r.ID || reverse.UndoOf != r.ID || !reflect.DeepEqual(reverse.Steps[0].Args, r.Steps[0].Preview.Undo) || strings.Count(w.output("writes"), "\n") != 1 {
		t.Fatal(reverse)
	}
	if done := w.approve(reverse); done.Status != request.Done || strings.Count(w.output("writes"), "\n") != 2 {
		t.Fatal(done)
	}
	if _, err := w.agent("undo", r.ID, "--reason", "again"); err == nil {
		t.Error("reverted across drift")
	}
}

func TestRuleDeletionAndDefaultRoute(t *testing.T) {
	w := changeWorld(t)
	w.groupFixture("old", 0)
	w.groupFixture("new", 7)
	w.routeFixture("1", "old", "new")
	listener := elbARN + "listener/app/demo/lb/id"
	w.set("listener", fmt.Sprintf(`{"Listeners":[{"ListenerArn":%q,"DefaultActions":[{"Type":"forward","TargetGroupArn":%q}]}]}`, listener, groupARN("old")))
	change := []string{"aws", "elbv2", "modify-listener", "--listener-arn", listener, "--default-actions", "Type=forward,TargetGroupArn=" + groupARN("new")}
	remove := []string{"aws", "elbv2", "delete-rule", "--rule-arn", ruleARN("1")}
	r := w.ask(askSteps(change, remove)...)
	if !strings.Contains(r.Steps[1].Preview.Previous, "/playout/*") || !strings.Contains(r.Steps[0].Preview.Subject, "default route") {
		t.Fatal(r)
	}
	done := w.approve(r)
	if done.Status != request.Done || !slices.Equal(reversible(done), []int{1}) || strings.Contains(string(w.view(r.ID).Result), "playout") {
		t.Fatal(done.Answer, string(done.Result))
	}
	undo := w.ask("undo", r.ID, "--reason=restore")
	if got := w.approve(undo); got.Status != request.Done || !strings.Contains(w.output("listener"), groupARN("old")) {
		t.Fatal(got)
	}
	if _, err := w.agent(askSteps(remove)...); err == nil || !strings.Contains(err.Error(), "RuleNotFound") || !strings.Contains(err.Error(), "missing rule") {
		t.Error("lost the AWS error", err)
	}
}

func TestUndoReversesOnlyConfirmedSteps(t *testing.T) {
	w := changeWorld(t)
	w.groupFixture("old", 0)
	w.groupFixture("new", 1)
	a, b := w.routeFixture("1", "old", "new"), w.routeFixture("2", "old", "new")
	done := w.approve(w.ask(askSteps(a, b, stopStep("refused"))...))
	if done.Status != request.Failed || !slices.Equal(reversible(done), []int{1, 2}) {
		t.Fatal(done.Answer)
	}
	restore := w.ask("undo", done.ID, "--reason=restore")
	if len(restore.Steps) != 2 || !slices.Equal(restore.Steps[0].Args, done.Steps[1].Preview.Undo) ||
		!slices.Equal(restore.Steps[1].Args, done.Steps[0].Preview.Undo) {
		t.Fatal(restore)
	}
	w.set("writes", "")
	w.routeFixture("2", "old", "new")
	if stale := w.approve(restore); stale.Status != request.Failed || w.output("writes") != "" {
		t.Error("ran a stale undo", stale.Answer, w.output("writes"))
	}
}

func TestDeleteOutcomes(t *testing.T) {
	for _, tc := range []struct {
		flag   string
		status request.Status
		writes int
	}{
		{"in-use", request.Done, 2}, {"lost", request.Unclear, 1}, {"lost-read", request.Unclear, 1}, {"denied", request.Failed, 1},
	} {
		t.Run(tc.flag, func(t *testing.T) {
			w := changeWorld(t)
			w.groupFixture("old", 0)
			w.set(tc.flag, "")
			r := w.ask(askSteps(deleteStep("old"), stopStep("next"))...)
			done := w.approve(r)
			writes := w.output("writes")
			if done.Status != tc.status || strings.Count(writes, "elbv2 delete-target-group") != tc.writes ||
				strings.Contains(writes, "next") != (tc.status == request.Done) || strings.Contains(done.Answer, "person@example.com") {
				t.Fatal(done.Answer, writes)
			}
			if strings.Contains(w.history(), `"kind":"retry"`) != (tc.flag == "in-use") {
				t.Error(w.history())
			}
			if _, err := w.agent("undo", r.ID, "--reason=test"); err == nil {
				t.Error("attempted to recreate a deleted group")
			}
		})
	}
}

func TestLookupsAreGuarded(t *testing.T) {
	w := changeWorld(t)
	w.groupFixture("old", 0)
	args := askSteps(deleteStep("old"))
	w.Update(func(s *store.Settings) error { s.Deny = []string{"elbv2 describe-target-groups"}; return nil })
	if _, err := w.agent(args...); err == nil || strings.Contains(w.calls(), "--profile") {
		t.Error("ran a switched-off lookup")
	}
	w.Update(func(s *store.Settings) error { s.Deny = nil; return nil })
	for _, response := range []string{`{}`, `{"TargetGroups":[]}`, `{"TargetGroups":[{"TargetGroupArn":"another","TargetGroupName":"old"}]}`, `{"TargetGroups":[],"NextToken":"more"}`} {
		w.set("group-old", response)
		if _, err := w.agent(args...); err == nil {
			t.Error("accepted incomplete or mismatched answer", response)
		}
	}
	w.groupFixture("old", 0)
	r := w.ask(args...)
	w.groupFixture("old", 1)
	if done := w.approve(r); done.Status != request.Failed || !strings.Contains(done.Answer, "live state changed") {
		t.Error("deleted after a new target registered", done)
	}
	r = w.ask(args...)
	w.Update(func(s *store.Settings) error { s.Deny = []string{"elbv2 delete-target-group"}; return nil })
	if done := w.approve(r); done.Status != request.Failed {
		t.Error("ran after settings changed", done)
	}
	w.Update(func(s *store.Settings) error { s.Deny = nil; return nil })
	r = w.ask(args...)
	other := demo
	other.Account = "111111111111"
	w.Connect(other)
	w.set("identity", strings.ReplaceAll(identity, demo.Account, other.Account))
	if done := w.approve(r); done.Status != request.Failed || w.output("writes") != "" {
		t.Error("ran against another connection", done)
	}
}

func TestNoHistoryNoSet(t *testing.T) {
	w := changeWorld(t)
	w.groupFixture("old", 0)
	history := filepath.Join(store.Dir(w.Home), "history")
	if err := os.Rename(history, history+"-gone"); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{askSteps(stopStep("a"), stopStep("b")), askSteps(deleteStep("old"))} {
		if _, err := w.agent(args...); !errors.Is(err, store.ErrHistory) {
			t.Fatal(err)
		}
	}
	if waiting, _ := w.Waiting(); len(waiting) > 0 || w.notified.Load() != 0 || strings.Contains(w.calls(), "--profile") {
		t.Error("used an account or created a review without history", waiting)
	}
}
