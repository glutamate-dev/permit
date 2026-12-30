package commands

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// walk visits every line of the catalog.
func walk(t *testing.T, visit func(name string, c Command)) {
	t.Helper()
	count := 0
	for parent, body := range sections() {
		for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
			word, _, _ := strings.Cut(line, " ")
			c, ok := find(parent, word)
			if !ok {
				t.Fatal(parent, line)
			}
			visit(strings.TrimPrefix(parent+" "+word, "aws "), c)
			count++
		}
	}
	if count < 20000 {
		t.Fatal("only", count, "commands")
	}
}

// AWS labels some changes as reads and Permit's own rules can be wrong. Every
// disagreement in favor of a read must be a reviewed line in overrides.txt.
func TestReadsAreReviewed(t *testing.T) {
	raw, err := os.ReadFile("overrides.txt")
	if err != nil {
		t.Fatal(err)
	}
	var reviewed []string
	for _, line := range strings.Split(string(raw), "\n") {
		line, _, _ = strings.Cut(line, "#")
		if words := strings.Fields(line); len(words) > 1 && words[0] == "read" {
			reviewed = append(reviewed, strings.Join(words[1:], " "))
		}
	}
	changes := []string{"add", "attach", "create", "delete", "detach", "disable", "enable", "grant", "invoke", "modify", "put",
		"register", "reject", "remove", "replace", "reset", "restore", "revoke", "rotate", "run", "send", "set", "start", "stop",
		"tag", "terminate", "untag", "update", "write"}
	walk(t, func(name string, c Command) {
		waiter := strings.Contains(name, " wait ")
		words := strings.Fields(name)
		verb, _, _ := strings.Cut(words[len(words)-1], "-")
		switch {
		case !slices.Contains([]Class{Read, Data, Credential, Operation, Configuration, Access, Delete, Local, Unknown}, c.Class):
			t.Error(name, c.Class)
		case c.Class != Read || waiter || slices.Contains(reviewed, name):
		case c.Label != 'r' || slices.Contains(changes, verb):
			t.Errorf("%s is a read without review", name)
		}
	})
}

// A field that AWS marks as sensitive is shown only after review.
func TestShownFieldsAreReviewed(t *testing.T) {
	raw, err := os.ReadFile("overrides.txt")
	if err != nil {
		t.Fatal(err)
	}
	var reviewed, shown []string
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(line, "unmask "); ok {
			reviewed = append(reviewed, rest)
		}
	}
	for parent, body := range sections() {
		for _, line := range strings.Split(body, "\n") {
			for _, field := range strings.Fields(line) {
				if path, ok := strings.CutPrefix(field, "~"); ok {
					shown = append(shown, parent+" "+strings.Fields(line)[0]+" "+path)
				}
			}
		}
	}
	slices.Sort(reviewed)
	slices.Sort(shown)
	if !slices.Equal(reviewed, shown) || len(shown) != 2 {
		t.Error(shown, reviewed)
	}
	c, _ := Lookup([]string{"stepfunctions", "describe-state-machine"})
	if slices.Contains(c.Masks, "definition") || !slices.Contains(c.Masks, "description") {
		t.Error(c.Masks)
	}
}

func TestClasses(t *testing.T) {
	for name, want := range map[string]Class{
		"ecs describe-services": Read, "rds describe-db-instances": Read, "iam list-roles": Read, "ec2 describe-instances": Read,
		"s3api get-bucket-policy": Read, "ecs wait services-stable": Read, "s3 ls": Read, "dynamodb describe-table": Read,
		"ce get-cost-and-usage": Read, "cloudwatch get-metric-data": Read,
		"s3api get-object": Data, "s3 cp": Data, "logs filter-log-events": Data, "logs tail": Data, "dynamodb scan": Data,
		"sqs receive-message": Data, "cognito-idp list-users": Data, "athena get-query-results": Data,
		"secretsmanager get-secret-value": Credential, "ssm get-parameter": Credential, "sts assume-role": Credential,
		"sts get-session-token": Credential, "ec2 get-password-data": Credential, "kms decrypt": Credential,
		"ecr get-login-password": Credential, "eks get-token": Credential, "glue get-connection": Credential, "configure export-credentials": Credential,
		"ecs run-task": Operation, "rds reboot-db-instance": Operation, "lambda invoke": Operation, "ecs stop-task": Operation,
		"ecs update-service": Configuration, "rds modify-db-instance": Configuration, "s3api put-object": Configuration, "bedrock-runtime converse": Configuration,
		"iam attach-role-policy": Access, "s3api put-bucket-policy": Access, "lakeformation grant-permissions": Configuration,
		"ec2 terminate-instances": Delete, "s3 rm": Delete, "glue delete-resource-policy": Delete, "iam delete-role": Delete,
		"configure set": Local, "sso login": Local, "ecs invent-service": Unknown, "nothing": Unknown, "rds": Unknown,
	} {
		c, n := Lookup(append(strings.Fields(name), "--option"))
		if c.Class != want || n != len(strings.Fields(name)) && want != Unknown {
			t.Errorf("%s is %s, want %s", name, c.Class, want)
		}
		if c.Class.Meaning() == "" || c.Class.Changes() != slices.Contains([]Class{Operation, Configuration, Access, Delete, Unknown}, c.Class) {
			t.Error(name, c.Class)
		}
	}
	if !strings.HasPrefix(Version(), "aws-cli/2.") {
		t.Error(Version())
	}
}

func TestParse(t *testing.T) {
	for line, want := range map[string]string{
		"ecs describe-services --cluster demo --services a b":              "ecs describe-services --cluster=demo --services a b",
		"--region eu-central-1 ecs list-clusters --no-cli-pager":           "ecs list-clusters",
		"ecs list-clusters --region=eu-central-1 --max-items 5":            "ecs list-clusters --max-items=5",
		"iam list-roles --path-prefix=/x=y/":                               "iam list-roles --path-prefix=/x=y/",
		"ec2 describe-instances --filters Name=tag:a,Values=b,c --dry-run": "ec2 describe-instances --filters Name=tag:a,Values=b,c --dry-run",
		"ecs wait services-stable --cluster demo --services api":           "ecs wait services-stable --cluster=demo --services api",
		"s3 ls s3://bucket/prefix --recursive":                             "s3 ls s3://bucket/prefix --recursive",
	} {
		call, err := Parse(strings.Fields(line))
		if got := strings.Join(call.Args(), " "); err != nil || got != want {
			t.Errorf("%s\n got %s %v", line, got, err)
		}
	}
	for _, line := range []string{
		"", "--region eu-central-1",
		"ecs describe-services --clust demo --services a",       // the CLI accepts shortened names
		"ecs list-clusters --endp http://localhost",             // also for global options
		"ecs list-clusters --endpoint-url http://localhost",     // another server
		"ecs list-clusters --profile a --profile b",             //
		"ecs list-clusters --profile -x",                        //
		"ecs list-clusters --region nowhere",                    //
		"ecs update-service --service x --servic y",             // changes are checked the same way
		"ecs update-service --service x --cli-input-json {}",    //
		"ecs update-service",                                    // --service is required
		"ecs invent-service --x",                                //
		"ecs list-clusters --region",                            //
		"ecs list-clusters --debug",                             // prints request details
		"ecs list-clusters --no-verify-ssl",                     //
		"ecs list-clusters --cli-input-json file:///etc/passwd", // loads a host file
		"ecs list-clusters --generate-cli-skeleton output",      //
		"iam list-roles --path-prefix file:///etc/passwd",       //
		"iam list-roles --path-prefix=fileb://key",              //
		"ec2 describe-instances --filters Name@=file:///x",      // loads one inside a value
		"ec2 describe-instances --filters",                      //
		"ecs describe-services --cluster demo",                  // --services is required
		"ecs describe-services --services a --services b",       //
		"ecs describe-services --services a -b",                 //
		"ecs list-clusters extra",                               //
		"ecs list-clusters --max-items",                         //
		"ec2 describe-instances --dry-run=yes",                  //
		"s3 ls one two",                                         //
	} {
		if call, err := Parse(strings.Fields(line)); err == nil {
			t.Errorf("%q became %q", line, call.Args())
		}
	}
	for _, args := range [][]string{{"iam", "list-roles", "--path-prefix", "a\x1b[31m"}, {"iam", "list-roles", "--path-prefix", strings.Repeat("a", maxArguments)}} {
		if _, err := Parse(args); err == nil {
			t.Errorf("%.40q", args)
		}
	}
	call, err := Parse(strings.Fields("--profile demo ecs update-service --service api --region us-east-1 --desired-count 2 --force-new-deployment"))
	if got := strings.Join(call.Args(), " "); err != nil || call.Profile != "demo" || call.Region != "us-east-1" || got != "ecs update-service --service=api --desired-count=2 --force-new-deployment" {
		t.Error(got, call.Profile, call.Region, err)
	}
	// A document can have several lines.
	if _, err := Parse([]string{"iam", "put-role-policy", "--role-name", "r", "--policy-name", "p", "--policy-document", "{\n\t\"Version\": \"1\"\n}"}); err != nil {
		t.Error(err)
	}
	// These would write a file on the host.
	for _, line := range []string{"s3api get-object --bucket b --key k out", "lambda invoke --function-name f out", "s3api get-object --bucket b --key k --outfile=out"} {
		if call, err := Parse(strings.Fields(line)); err == nil || call.Class == "" {
			t.Error(line, err)
		}
	}
}

func BenchmarkLookup(b *testing.B) {
	for b.Loop() {
		Lookup([]string{"ec2", "describe-instances"})
	}
}

// All names with which AWS CLI 2.44 pages by hand, from its paginator models.
func TestManualPaging(t *testing.T) {
	for _, name := range strings.Fields(`continuation-token exclusive-start-backup-arn exclusive-start-key exclusive-start-shard-id
		exclusive-start-table-name key-marker limit marker max-annotation-results max-buckets max-datapoints max-directory-buckets max-jobs
		max-keys max-namespaces max-number-of-domains max-parts max-records max-results max-rows max-tables max-uploads maximum-page-size
		next-marker next-page-token next-token number-of-lines page-token pagination-token part-number-marker position resources-per-page
		start-record-identifier start-record-name start-record-type upload-id-marker version-id-marker`) {
		c := Call{Command: Command{Options: []Option{{Name: "max-items"}}}, set: []string{name}}
		if c.Bound(5); len(c.args) != 0 {
			t.Error(name)
		}
	}
	for _, name := range []string{"starting-token", "page-size", "filters"} {
		c := Call{Command: Command{Options: []Option{{Name: "max-items"}}}, set: []string{name}}
		if c.Bound(5); !slices.Equal(c.args, []string{"--max-items=5"}) {
			t.Error(name, c.args)
		}
	}
}
