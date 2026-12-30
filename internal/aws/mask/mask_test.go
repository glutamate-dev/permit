package mask

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/aws/commands"
)

const secret = "SYNTHETIC-hunter2-Zq81"

func masks(t *testing.T, name string) []string {
	t.Helper()
	c, _ := commands.Lookup(strings.Fields(name))
	if c.Class != commands.Read {
		t.Fatal(name, c.Class)
	}
	return c.Masks
}

// Every case plants a synthetic secret where AWS or its users put real ones.
func TestSecretsNeverLeave(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "abcDEF123_-x"
	for name, tc := range map[string]struct{ command, response, keep string }{
		"task environment":     {"ecs describe-task-definition", `{"taskDefinition":{"containerDefinitions":[{"name":"api","environment":[{"name":"LOG","value":"SECRET"},{"name":"DB_PASSWORD","value":"SECRET"}]}]}}`, "DB_PASSWORD"},
		"function environment": {"lambda get-function-configuration", `{"FunctionName":"f","Environment":{"Variables":{"PLAIN":"SECRET"}}}`, "PLAIN"},
		"function code link":   {"lambda get-function", `{"Code":{"RepositoryType":"S3","Location":"https://x.s3.amazonaws.com/f?SECRET"}}`, "RepositoryType"},
		"build variables":      {"codebuild batch-get-projects", `{"projects":[{"environment":{"type":"LINUX","image":"standard:8","environmentVariables":[{"name":"X","value":"SECRET","type":"PLAINTEXT"}]}}]}`, "standard:8"},
		"stack parameter":      {"cloudformation describe-stacks", `{"Stacks":[{"Parameters":[{"ParameterKey":"DbPassword","ParameterValue":"SECRET"},{"ParameterKey":"Size","ParameterValue":"small"}]}]}`, "small"},
		"stack output":         {"cloudformation describe-stacks", `{"Stacks":[{"Outputs":[{"OutputKey":"ApiToken","OutputValue":"SECRET"}]}]}`, "ApiToken"},
		"instance user data":   {"ec2 describe-instance-attribute", `{"InstanceId":"i-1","UserData":{"Value":"SECRET"}}`, "i-1"},
		"launch template":      {"ec2 describe-launch-template-versions", `{"LaunchTemplateVersions":[{"LaunchTemplateData":{"ImageId":"ami-1","UserData":"SECRET"}}]}`, "ami-1"},
		"vpn shared key":       {"ec2 describe-vpn-connections", `{"VpnConnections":[{"CustomerGatewayConfiguration":"<xml>SECRET</xml>","Options":{"TunnelOptions":[{"PreSharedKey":"SECRET"}]},"State":"available"}]}`, "available"},
		"tag":                  {"ec2 describe-instances", `{"Reservations":[{"Instances":[{"Tags":[{"Key":"api_key","Value":"SECRET"},{"Key":"Name","Value":"web"}]}]}]}`, "web"},
		"connection address":   {"ecs describe-services", `{"note":"postgres://app:SECRET@db.internal:5432/app"}`, "db.internal"},
		"command line":         {"ecs describe-services", `{"command":["run --password SECRET --verbose"]}`, "--verbose"},
		"settings in text":     {"ecs describe-services", `{"text":"host=db;Password=SECRET;timeout=5"}`, "timeout=5"},
		"header":               {"ecs describe-services", `{"text":"Authorization: Bearer SECRET"}`, "Authorization"},
		"json in a string":     {"ecs describe-services", `{"policy":"{\"clientSecret\":\"SECRET\",\"n\":12345678901234567890}"}`, "12345678901234567890"},
		"second json string":   {"ecs describe-services", `{"items":[{"p":"{\"password\":\"SECRET\"}"},{"p":"{\"password\":\"SECRET\"}"}]}`, "items"},
		"deeper json":          {"ecs describe-services", `{"p":"{\"q\":\"{\\\"password\\\":\\\"SECRET\\\"}\"}"}`, "q"},
		"workflow":             {"stepfunctions describe-state-machine", `{"name":"demo","definition":"{\"StartAt\":\"Call\",\"States\":{\"Call\":{\"Type\":\"Task\",\"Resource\":\"arn:aws:states:::ecs:runTask.sync\",\"Parameters\":{\"Overrides\":{\"ContainerOverrides\":[{\"Environment\":[{\"Name\":\"MODE\",\"Value\":\"SECRET\"}]}]},\"Headers\":{\"Authorization\":\"Basic SECRET\",\"x-api-key\":\"SECRET\",\"X-Trace\":\"Bearer SECRET\"},\"Payload\":{\"clientSecret\":\"SECRET\",\"url\":\"https://u:SECRET@example.com/\",\"password.$\":\"$.db.password\"}}}}}"}`, `$.db.password`},
		"workflow comment":     {"stepfunctions describe-state-machine", `{"name":"demo","definition":"{\"States\":{}}","description":"SECRET"}`, "States"},
		"private key":          {"ecs describe-services", `{"x":"-----BEGIN RSA PRIVATE KEY-----\nSECRET\n-----END RSA PRIVATE KEY-----"}`, "x"},
		"cut private key":      {"ecs describe-services", `{"x":"-----BEGIN PRIVATE KEY-----\nSECRET"}`, "x"},
		"presigned link":       {"ecs describe-services", `{"x":"https://b.s3.amazonaws.com/k?X-Amz-Signature=SECRET&X-Amz-Expires=60"}`, "X-Amz-Expires=60"},
		"token format":         {"ecs describe-services", `{"x":"use JWT now"}`, "now"},
		"field name":           {"ecs describe-services", `{"masterUserPassword":"SECRET","MasterUsername":"admin"}`, "admin"},
	} {
		in := strings.ReplaceAll(strings.ReplaceAll(tc.response, "SECRET", secret), "JWT", jwt)
		out, found, err := Response([]byte(in), masks(t, tc.command))
		if err != nil || !json.Valid(out) || len(found) == 0 {
			t.Errorf("%s: %s %v %v", name, out, found, err)
			continue
		}
		for _, hidden := range []string{secret, jwt} {
			if strings.Contains(string(out), hidden) || strings.Contains(strings.Join(found, " "), hidden) {
				t.Errorf("%s leaked: %s", name, out)
			}
		}
		if !strings.Contains(string(out), tc.keep) {
			t.Errorf("%s lost %q: %s", name, tc.keep, out)
		}
	}
}

func TestOrdinaryValuesStay(t *testing.T) {
	for name, in := range map[string]string{
		"references":    `{"MasterUserSecret":{"SecretArn":"arn:aws:secretsmanager:eu-central-1:000000000000:secret:db-AbCdEf"},"secrets":[{"name":"DB_PASSWORD","valueFrom":"arn:aws:ssm:eu-central-1:000000000000:parameter/db"}]}`,
		"arn in text":   `{"x":"uses arn:aws:secretsmanager:eu-central-1:000000000000:secret:db-AbCdEf for login"}`,
		"paging":        `{"NextToken":"abc123","nextToken":"def456"}`,
		"dates":         `{"PasswordLastUsed":"2026-12-30T10:00:00Z","PasswordLastChanged":"2026-12-01"}`,
		"policy":        `{"PasswordPolicy":{"MinimumPasswordLength":14,"RequireSymbols":true}}`,
		"metadata":      `{"AccessKeyMetadata":[{"UserName":"ci","AccessKeyId":"AKIAEXAMPLE","Status":"Active"}]}`,
		"numbers":       `{"id":12345678901234567890,"ratio":0.10}`,
		"environment":   `{"environment":"production","Environment":{"type":"LINUX","image":"x"}}`,
		"html":          `{"url":"https://example.com/?a=1&b=<2>"}`,
		"policy string": `{"Policy":"{\"Version\":\"2012-10-17\",\"Statement\":[]}"}`,
		"shell":         `{"command":["sh","-c","run --token $TOKEN"]}`,
		"empty":         `{"userData":"","password":null}`,
	} {
		out, found, err := Response([]byte(in), nil)
		if err != nil || len(found) != 0 {
			t.Errorf("%s: %s %v %v", name, out, found, err)
			continue
		}
		var a, b any
		if json.Unmarshal([]byte(in), &a) != nil || json.Unmarshal(out, &b) != nil {
			t.Fatal(name)
		}
		x, _ := json.Marshal(a)
		y, _ := json.Marshal(b)
		if string(x) != string(y) {
			t.Errorf("%s changed: %s", name, out)
		}
	}
	if out, _, _ := Response([]byte(`{"id":12345678901234567890}`), nil); !strings.Contains(string(out), "12345678901234567890") {
		t.Error("lost precision", string(out))
	}
}

func TestBadResponses(t *testing.T) {
	deep := strings.Repeat("[", 200) + strings.Repeat("]", 200)
	for _, in := range []string{"", "<html>", `{"a":1} {"b":2}`, `{"a":`, deep} {
		if out, _, err := Response([]byte(in), nil); err == nil || out != nil {
			t.Errorf("%.20q: %s", in, out)
		}
	}
}

func FuzzResponse(f *testing.F) {
	f.Add(`{"environment":[{"name":"A","value":"b"}],"x":"{\"password\":\"abcd\"}"}`)
	f.Fuzz(func(t *testing.T, in string) {
		out, _, err := Response([]byte(in), []string{"a.b[]", "environment", "m{}.x"})
		if err == nil && !json.Valid(out) {
			t.Fatal(string(out))
		}
	})
}
