package trail

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

const (
	cliAgent = "aws-cli/2.44.0 md/awscrt#0.38.1 ua/2.1 os/macos#27.3.0 lang/python#3.15.3 m/b,F,N%s cfg/retry-mode#standard%s"
	role     = `{"type":"AssumedRole","arn":"arn:aws:sts::000000000000:assumed-role/Admin/%s","accountId":"000000000000","accessKeyId":"ASIASECRETKEY","sessionContext":{"sessionIssuer":{"userName":"Admin"}}}`
)

func person() string { return fmt.Sprintf(role, "sam") }

func web(provider string) string {
	return fmt.Sprintf(`{"type":"AssumedRole","arn":"arn:aws:sts::000000000000:assumed-role/Deploy/job","sessionContext":{"sessionIssuer":{"userName":"Deploy"},"webIdFederationData":{"federatedProvider":%q}}}`, provider)
}

type fake struct {
	id, source, name, agent, identity, extra string
	at                                       time.Time
	resources                                []string
}

func (f fake) item() map[string]any {
	if f.source == "" {
		f.source = "rds.amazonaws.com"
	}
	if f.name == "" {
		f.name = "ModifyDBInstance"
	}
	if f.identity == "" {
		f.identity = person()
	}
	if f.at.IsZero() {
		f.at = now.Add(-time.Hour)
	}
	agent, _ := json.Marshal(f.agent)
	record := fmt.Sprintf(`{"eventID":%q,"eventTime":%q,"eventSource":%q,"eventName":%q,"awsRegion":"eu-central-1","sourceIPAddress":"203.0.113.9","userAgent":%s,"userIdentity":%s%s}`,
		f.id, f.at.Format(time.RFC3339), f.source, f.name, agent, f.identity, f.extra)
	var resources []map[string]string
	for _, name := range f.resources {
		resources = append(resources, map[string]string{"ResourceName": name})
	}
	return map[string]any{"EventId": f.id, "CloudTrailEvent": record, "Resources": resources}
}

func page(t *testing.T, items ...any) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{"Events": append([]any{}, items...)})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func parse(t *testing.T, list ...fake) []Event {
	t.Helper()
	var items []any
	for i, f := range list {
		if f.id == "" {
			f.id = fmt.Sprintf("event-%d", i)
		}
		items = append(items, f.item())
	}
	events, _, unreadable, err := Parse(page(t, items...))
	if err != nil || unreadable != 0 || len(events) != len(list) {
		t.Fatal(events, unreadable, err)
	}
	return events
}

func TestOrigins(t *testing.T) {
	task := fmt.Sprintf(role, "0123456789abcdef0123456789abcdef")
	instance := fmt.Sprintf(role, "i-0123456789abcdef0")
	for name, tc := range map[string]struct {
		event fake
		want  Origin
		tool  string
		who   string
	}{
		"person in a shell":   {fake{agent: fmt.Sprintf(cliAgent, "", "")}, CLI, "", "Admin/sam"},
		"Claude Code":         {fake{agent: fmt.Sprintf(cliAgent, ",AN", "")}, Agent, "Claude Code", "Admin/sam"},
		"Codex":               {fake{agent: fmt.Sprintf(cliAgent, ",AP", "")}, Agent, "Codex", "Admin/sam"},
		"bracketed agent":     {fake{agent: "[" + fmt.Sprintf(cliAgent, ",AW", "") + "]"}, Agent, "Cursor", "Admin/sam"},
		"Permit":              {fake{agent: fmt.Sprintf(cliAgent, "", " app/permit")}, Permit, "", "Admin/sam"},
		"similar app ID":      {fake{agent: fmt.Sprintf(cliAgent, "", " app/permit-other")}, CLI, "", "Admin/sam"},
		"code elsewhere":      {fake{agent: fmt.Sprintf(cliAgent, "", " app/AN")}, CLI, "", "Admin/sam"},
		"Terraform provider":  {fake{agent: "APN/1.0 HashiCorp/1.0 Terraform/1.12.5 (+https://www.terraform.io) terraform-provider-aws/6.0 aws-sdk-go-v2/1.39"}, OpenTofu, "", "Admin/sam"},
		"tofu from an agent":  {fake{agent: "APN/1.0 HashiCorp/1.0 Terraform/1.12.5 aws-sdk-go-v2/1.39 m/AN"}, OpenTofu, "Claude Code", "Admin/sam"},
		"GitLab login":        {fake{agent: fmt.Sprintf(cliAgent, "", ""), identity: web("arn:aws:iam::000000000000:oidc-provider/gitlab.com")}, Pipeline, "", "Deploy/job"},
		"GitHub login":        {fake{agent: "Boto3/1.40", identity: web("arn:aws:iam::000000000000:oidc-provider/token.actions.githubusercontent.com")}, Pipeline, "", "Deploy/job"},
		"tofu in a pipeline":  {fake{agent: "HashiCorp/1.0 Terraform/1.12.5", identity: web("arn:aws:iam::000000000000:oidc-provider/gitlab.com")}, OpenTofu, "", "Deploy/job"},
		"other web login":     {fake{agent: "Boto3/1.40", identity: web("arn:aws:iam::000000000000:oidc-provider/notgitlab.com.example")}, SDK, "", "Deploy/job"},
		"console session":     {fake{agent: "AWS Internal", extra: `,"sessionCredentialFromConsole":"true"`}, Console, "", "Admin/sam"},
		"console browser":     {fake{agent: "Mozilla/5.0 (Macintosh)"}, Console, "", "Admin/sam"},
		"script":              {fake{agent: "Boto3/1.40 md/Botocore#1.40 lang/python#3.15"}, SDK, "", "Admin/sam"},
		"no user agent":       {fake{}, SDK, "", "Admin/sam"},
		"ECS task":            {fake{agent: "aws-sdk-go-v2/1.39", identity: task}, Workload, "", "Admin"},
		"instance":            {fake{agent: fmt.Sprintf(cliAgent, "", ""), identity: instance}, Workload, "", "Admin"},
		"function":            {fake{agent: "Boto3/1.40 exec-env/AWS_Lambda_python3.14"}, Workload, "", "Admin"},
		"CloudFormation":      {fake{agent: "cloudformation.amazonaws.com", identity: `{"type":"AssumedRole","arn":"arn:aws:sts::000000000000:assumed-role/Admin/sam","invokedBy":"cloudformation.amazonaws.com","sessionContext":{"sessionIssuer":{"userName":"Admin"}}}`}, CloudFormation, "", "Admin/sam"},
		"service":             {fake{agent: "autoscaling.amazonaws.com", identity: `{"type":"AWSService","invokedBy":"autoscaling.amazonaws.com"}`}, Service, "", "autoscaling.amazonaws.com"},
		"service event":       {fake{identity: `{}`, extra: `,"eventType":"AwsServiceEvent"`}, Service, "", "unknown"},
		"IAM user":            {fake{agent: fmt.Sprintf(cliAgent, "", ""), identity: `{"type":"IAMUser","userName":"deploy","accessKeyId":"AKIASECRET"}`}, CLI, "", "deploy"},
		"root user":           {fake{agent: "Mozilla/5.0", identity: `{"type":"Root","arn":"arn:aws:iam::000000000000:root"}`}, Console, "", "root user"},
		"name with an escape": {fake{identity: `{"type":"IAMUser","userName":"\u001b[31mred"}`}, SDK, "", "unknown"},
	} {
		e := parse(t, tc.event)[0]
		if e.Origin != tc.want || e.Tool != tc.tool || e.Who != tc.who {
			t.Errorf("%s: %+v", name, e)
		}
	}
}

func TestParse(t *testing.T) {
	good := fake{id: "good", resources: []string{"AKIASECRET", "db-1", "db-1", "bad\nname"}, extra: `,"requestParameters":{"masterUserPassword":"SECRET"},"responseElements":{"token":"SECRET"}`}
	bad := func(old, new string) map[string]any {
		item := fake{id: "bad"}.item()
		item["CloudTrailEvent"] = strings.Replace(item["CloudTrailEvent"].(string), old, new, 1)
		return item
	}
	events, next, unreadable, err := Parse(page(t, good.item(),
		map[string]any{"CloudTrailEvent": "not json"}, map[string]any{},
		bad("rds.amazonaws.com", "rds.example.com"), bad("ModifyDBInstance", "Modify DB"), bad(`"awsRegion":"eu-central-1"`, `"awsRegion":""`)))
	if err != nil || next != "" || unreadable != 5 || len(events) != 1 {
		t.Fatal(events, next, unreadable, err)
	}
	if !slices.Equal(events[0].Resources, []string{"db-1"}) {
		t.Fatal(events[0].Resources)
	}
	encoded, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"SECRET", "203.0.113.9"} {
		if strings.Contains(string(encoded), private) {
			t.Error("kept", private)
		}
	}
	for _, response := range []string{"", "[]", "{}", `{"Events":null}`, `{"Events":[],"NextToken":"bad token"}`} {
		if _, _, _, err := Parse([]byte(response)); err == nil {
			t.Error(response)
		}
	}
	if events, _, _, err := Parse([]byte(`{"Events":[]}`)); err != nil || len(events) != 0 {
		t.Fatal(events, err)
	}
}

func update(id, service, app string, at time.Time) fake {
	return fake{id: id, source: "ecs.amazonaws.com", name: "UpdateService", agent: fmt.Sprintf(cliAgent, "", app), at: at,
		extra: fmt.Sprintf(`,"requestParameters":{"cluster":"arn:aws:ecs:eu-central-1:000000000000:cluster/demo","service":"arn:aws:ecs:eu-central-1:000000000000:service/demo/%s","desiredCount":3}`, service)}
}

func sent(name string, at time.Time, accepted bool) Write {
	return Write{Change: "cs-" + name, Region: "eu-central-1", Cluster: "demo", Name: name, From: at, Until: at.Add(2 * time.Second), Accepted: accepted}
}

func TestReconcile(t *testing.T) {
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	refused := update("refused", "api", "", ago(5*time.Hour))
	refused.extra += `,"errorCode":"AccessDenied"`
	other := sent("api", ago(5*time.Hour), true)
	other.Region = "us-west-2"
	events := parse(t,
		update("person", "api", "", ago(3*time.Hour).Add(-30*time.Second)), // close in time, not Permit's
		update("own", "api", " app/permit", ago(3*time.Hour)),
		update("older", "worker", "", ago(4*time.Hour)), // sent before requests carried an app ID
		update("elsewhere", "queue", " app/permit", ago(2*time.Hour)),
		refused,
		fake{id: "login", source: "signin.amazonaws.com", name: "ConsoleLogin", agent: "Mozilla/5.0"},
		fake{id: "token", source: "sso.amazonaws.com", name: "CreateToken", identity: `{"type":"Unknown","principalId":"x"}`},
		fake{id: "assignment", source: "sso.amazonaws.com", name: "CreateAccountAssignment", at: ago(23 * time.Hour)},
		fake{id: "signup", source: "cognito-idp.amazonaws.com", name: "SignUp", agent: "Mozilla/5.0", identity: `{"type":"Unknown","principalId":"Anonymous"}`},
		fake{id: "list", source: "appflow.amazonaws.com", name: "ListConnectors"},
	)
	events = append(events, events[1]) // pages can overlap
	complete := []Coverage{{Region: "eu-central-1", Since: ago(24 * time.Hour), Complete: true}}
	base := Report{Account: "0000", Since: ago(24 * time.Hour), Until: now, Regions: complete}
	writes := []Write{
		sent("api", ago(3*time.Hour), true), sent("worker", ago(4*time.Hour), true),
		sent("lost", ago(6*time.Hour), true), sent("silent", ago(6*time.Hour), false),
		sent("recent", ago(5*time.Minute), true), other,
	}
	r := Reconcile(base, events, writes)
	ids := func(list []Event) (out []string) {
		for _, e := range list {
			out = append(out, e.ID)
		}
		return
	}
	names := func(list []Write) (out []string) {
		for _, w := range list {
			out = append(out, w.Name)
		}
		return
	}
	var planned []string
	for _, m := range r.Planned {
		planned = append(planned, m.Name+"="+m.Event)
	}
	for _, check := range []struct{ got, want []string }{
		{planned, []string{"api=own", "worker=older"}},
		{ids(r.Unplanned), []string{"elsewhere", "person", "assignment"}},
		{ids(r.Failed), []string{"refused"}},
		{names(r.Missing), []string{"lost"}},
		{names(r.Unsettled), []string{"silent"}},
		{names(r.Unchecked), []string{"recent", "api"}},
	} {
		if !slices.Equal(check.got, check.want) {
			t.Errorf("got %v, want %v", check.got, check.want)
		}
	}
	if r.SignIns != 2 || r.AppUsers != 1 || r.Reads != 1 {
		t.Error(r.SignIns, r.AppUsers, r.Reads)
	}
	text := r.Text()
	for _, part := range []string{"eu-central-1 · complete", "outside OpenTofu and Permit · 2", "not in this Mac's history · 1",
		"ecs UpdateService · Admin/sam", "Planned in Permit · 2", "likely match", "MISSING from CloudTrail although AWS accepted them · 1", "1 failed attempts · 2 sign-ins and role sessions · 1 logins of app users · 1 reads"} {
		if !strings.Contains(text, part) {
			t.Errorf("%q not in\n%s", part, text)
		}
	}

	// A gap in the evidence must never turn into a claim about a write.
	for name, region := range map[string]Coverage{
		"cut short":  {Region: "eu-central-1", Since: ago(time.Hour), Problem: "stopped"},
		"cut":        {Region: "eu-central-1", Since: ago(24 * time.Hour), Cuts: []Cut{{"UpdateService", ago(time.Hour)}}},
		"unreadable": {Region: "eu-central-1", Since: ago(24 * time.Hour), Complete: true, Unreadable: 1},
		"absent":     {Region: "us-east-1", Since: ago(24 * time.Hour), Complete: true},
	} {
		base.Regions = []Coverage{region}
		if r := Reconcile(base, nil, writes); len(r.Missing)+len(r.Unsettled) != 0 || len(r.Unchecked) != len(writes) {
			t.Error(name, r.Missing, r.Unsettled)
		}
	}
	base.Regions = []Coverage{{Region: "eu-central-1", Since: ago(24 * time.Hour), Operations: 9, Cuts: []Cut{{"PutRule", ago(time.Hour)}}}}
	if r := Reconcile(base, nil, writes); len(r.Missing) != 3 || !strings.Contains(r.Text(), "only 9 selected operations · INCOMPLETE, too many events for PutRule before 30 Dec 11:00") {
		t.Error(r.Missing, r.Text())
	}
	base.Regions = []Coverage{{Region: "eu-central-1", Since: now, Problem: "no access"}, {Region: "us-east-1", Since: ago(time.Hour), Problem: "stopped", Unreadable: 2}}
	base.History, base.UnreadableHistory = ago(time.Hour), 1
	text = Reconcile(base, nil, nil).Text()
	for _, part := range []string{"eu-central-1 · NOT CHECKED · no access", "us-east-1 · INCOMPLETE, covers changes since 30 Dec 11:00 · stopped · 2 unreadable", "session files are damaged", "history starts 30 Dec 11:00"} {
		if !strings.Contains(text, part) {
			t.Errorf("%q not in\n%s", part, text)
		}
	}
}

func TestTextGroups(t *testing.T) {
	var list []fake
	for i := range maxRows + 3 {
		for range i + 1 {
			list = append(list, fake{name: fmt.Sprintf("Change%02d", i), agent: fmt.Sprintf(cliAgent, ",AN", ""),
				resources: []string{fmt.Sprintf("arn:aws:rds:eu-central-1:000000000000:db:db-%d", len(list))}})
		}
	}
	for i := range 3 { // one row for a pipeline, whatever the job number
		list = append(list, fake{name: "Deploy", agent: fmt.Sprintf(cliAgent, "", ""), identity: fmt.Sprintf(role, fmt.Sprintf("ci-1941154497%d", i))})
	}
	text := Reconcile(Report{Account: "0000", Until: now}, parse(t, list...), nil).Text()
	for _, part := range []string{"15 × rds Change14 · Claude Code as Admin/sam", " +13", "and 3 more kinds of change", "3 × rds Deploy · Admin/ci-*"} {
		if !strings.Contains(text, part) {
			t.Errorf("%q not in\n%s", part, text)
		}
	}
	if strings.Contains(text, "Change02") || strings.Contains(text, "000000000000") {
		t.Error(text)
	}
}

func TestOperations(t *testing.T) {
	seen := map[string]bool{}
	for _, name := range Operations {
		if !namePattern.MatchString(name) || readName.MatchString(name) || seen[name] {
			t.Error(name)
		}
		seen[name] = true
	}
	if !seen["UpdateService"] {
		t.Error("Permit's own writes are not covered")
	}
}

func TestPipelines(t *testing.T) {
	deploy := fmt.Sprintf(strings.ReplaceAll(role, "Admin", "Deploy"), "job-7")
	cli := fmt.Sprintf(cliAgent, "", "")
	events := parse(t,
		fake{id: "job", agent: cli, identity: deploy},
		fake{id: "user", agent: cli, identity: `{"type":"IAMUser","userName":"gitlab"}`},
		fake{id: "browser", agent: "Mozilla/5.0", identity: deploy},
		fake{id: "agent", agent: fmt.Sprintf(cliAgent, ",AN", ""), identity: deploy},
		fake{id: "person", agent: cli},
	)
	r := Reconcile(Report{Account: "0000", Until: now, Pipelines: []string{"Deploy", "gitlab"}}, events, nil)
	got := map[string]Origin{}
	for _, e := range r.Unplanned {
		got[e.ID] = e.Origin
	}
	for id, want := range map[string]Origin{"job": Pipeline, "user": Pipeline, "browser": Console, "agent": Agent, "person": CLI} {
		if got[id] != want {
			t.Errorf("%s: %s", id, got[id])
		}
	}
	if text := r.Text(); !strings.Contains(text, "Changed by pipelines · 2") || !strings.Contains(text, "outside OpenTofu and Permit · 3") {
		t.Error(text)
	}
}
