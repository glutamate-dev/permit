// Package trail sorts recorded AWS changes by origin and compares them with
// the changes that Permit carried out. It has no host I/O.
package trail

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Origin says how a change reached AWS, as far as CloudTrail can tell.
type Origin string

const (
	Agent          Origin = "agent"
	Permit         Origin = "permit"
	Console        Origin = "console"
	CLI            Origin = "cli"
	SDK            Origin = "sdk"
	Pipeline       Origin = "pipeline"
	OpenTofu       Origin = "opentofu"
	CloudFormation Origin = "cloudformation"
	Workload       Origin = "workload"
	Service        Origin = "service"
)

// Event is one recorded change. It keeps names only. Request parameters,
// addresses and access keys are dropped while parsing.
type Event struct {
	ID        string    `json:"id"`
	At        time.Time `json:"at"`
	Region    string    `json:"region"`
	Service   string    `json:"service"`
	Action    string    `json:"action"`
	Origin    Origin    `json:"origin"`
	Tool      string    `json:"tool,omitempty"` // the agent, when known
	Who       string    `json:"who"`
	Resources []string  `json:"resources,omitempty"`
	Error     string    `json:"error,omitempty"`
	left      reason
	principal string // the IAM role or user, without a session name
	cluster   string // of an ECS service update
	target    string
}

// reason says why an event is only counted. AWS marks all of these as changes.
type reason int

const (
	listed  reason = iota
	signIn         // logging in or taking a role changes no resource
	appUser        // sign-ups and logins from an app's own users, without an AWS identity
	readOp         // named like a read, such as appflow ListConnectors
)

type record struct {
	ID          string          `json:"eventID"`
	Time        time.Time       `json:"eventTime"`
	Source      string          `json:"eventSource"`
	Name        string          `json:"eventName"`
	Type        string          `json:"eventType"`
	Region      string          `json:"awsRegion"`
	Agent       string          `json:"userAgent"`
	Error       string          `json:"errorCode"`
	FromConsole json.RawMessage `json:"sessionCredentialFromConsole"`
	Parameters  json.RawMessage `json:"requestParameters"`
	Identity    struct {
		Type      string `json:"type"`
		Arn       string `json:"arn"`
		Account   string `json:"accountId"`
		UserName  string `json:"userName"`
		InvokedBy string `json:"invokedBy"`
		Session   struct {
			Issuer struct {
				UserName string `json:"userName"`
			} `json:"sessionIssuer"`
			InstanceRole string `json:"ec2RoleDelivery"`
			Web          struct {
				Provider string `json:"federatedProvider"`
			} `json:"webIdFederationData"`
		} `json:"sessionContext"`
	} `json:"userIdentity"`
}

var (
	namePattern     = regexp.MustCompile(`^[A-Za-z0-9_:.-]{1,128}$`)
	sourcePattern   = regexp.MustCompile(`^([a-z0-9.-]{1,64})\.amazonaws\.com$`)
	regionPattern   = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	workloadPattern = regexp.MustCompile(`^(i-[0-9a-f]{8,17}|[0-9a-f]{32})$`) // EC2 instance or ECS task
	readName        = regexp.MustCompile(`^(BatchGet|Describe|Get|List)[A-Z]`)
	tokenPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+/=_-]*$`)
)

// IAM Identity Center also records real changes, such as CreateAccountAssignment.
var signIns = []string{"sso Authenticate", "sso CreateToken", "sso Federate", "sso Logout", "sso-oauth CreateToken"}

// Parse reads one page of LookupEvents output. Records that cannot be
// understood are counted, so a report can state what it left out.
func Parse(page []byte) (events []Event, next string, unreadable int, err error) {
	var out struct {
		Events *[]struct {
			Record    string `json:"CloudTrailEvent"`
			Resources []struct {
				Name string `json:"ResourceName"`
			} `json:"Resources"`
		} `json:"Events"`
		Next string `json:"NextToken"`
	}
	if json.Unmarshal(page, &out) != nil || out.Events == nil || out.Next != "" && (len(out.Next) > 8192 || !tokenPattern.MatchString(out.Next)) {
		return nil, "", 0, errors.New("unexpected CloudTrail response")
	}
	for _, item := range *out.Events {
		var r record
		if json.Unmarshal([]byte(item.Record), &r) != nil {
			unreadable++
			continue
		}
		e, ok := r.event()
		if !ok {
			unreadable++
			continue
		}
		for _, resource := range item.Resources {
			// An access key names a login, not something that changed.
			if name := printable(resource.Name); name != "" && !strings.HasPrefix(name, "AKIA") && !strings.HasPrefix(name, "ASIA") {
				e.Resources = append(e.Resources, name)
			}
		}
		if e.target != "" && len(e.Resources) == 0 {
			e.Resources = []string{e.target}
		}
		slices.Sort(e.Resources)
		e.Resources = slices.Compact(e.Resources)
		events = append(events, e)
	}
	return events, out.Next, unreadable, nil
}

func (r record) event() (Event, bool) {
	source := sourcePattern.FindStringSubmatch(r.Source)
	if r.ID == "" || !namePattern.MatchString(r.ID) || r.Time.IsZero() || source == nil ||
		!namePattern.MatchString(r.Name) || !regionPattern.MatchString(r.Region) {
		return Event{}, false
	}
	e := Event{ID: r.ID, At: r.Time.UTC(), Region: r.Region, Service: source[1], Action: r.Name, Error: printable(r.Error)}
	if r.Error != "" && e.Error == "" {
		e.Error = "unknown"
	}
	e.Origin, e.Tool = r.origin()
	e.Who = r.who(e.Origin)
	e.principal, _, _ = strings.Cut(r.who(Workload), "/")
	switch {
	case e.Service == "signin" || e.Service == "sts" || r.Type == "AwsConsoleSignIn" || slices.Contains(signIns, e.Service+" "+e.Action):
		e.left = signIn
	case r.Identity.Type == "Unknown" && r.Identity.Arn == "" && r.Identity.Account == "":
		e.left = appUser
	case readName.MatchString(e.Action):
		e.left = readOp
	}
	if e.Service == "ecs" && e.Action == "UpdateService" {
		var p struct{ Cluster, Service string }
		if json.Unmarshal(r.Parameters, &p) == nil {
			e.cluster, e.target = lastSegment(p.Cluster), printable(lastSegment(p.Service))
			if e.cluster == "" {
				e.cluster = "default"
			}
		}
	}
	return e, true
}

func (r record) sessionName() string {
	if _, resource, ok := strings.Cut(r.Identity.Arn, ":assumed-role/"); ok {
		if _, name, ok := strings.Cut(resource, "/"); ok {
			return name
		}
	}
	return ""
}

func (r record) who(o Origin) string {
	id := r.Identity
	name := ""
	switch id.Type {
	case "Root":
		name = "root user"
	case "AssumedRole":
		role := id.Session.Issuer.UserName
		if role == "" {
			_, resource, _ := strings.Cut(id.Arn, ":assumed-role/")
			role, _, _ = strings.Cut(resource, "/")
		}
		// Workload sessions are named after instances and functions.
		if name = role; role != "" && o != Workload && o != Service && r.sessionName() != "" {
			name += "/" + r.sessionName()
		}
	case "AWSService":
		name = id.InvokedBy
	case "AWSAccount":
		name = "account " + id.Account
	default:
		name = id.UserName
	}
	if name = printable(name); name == "" {
		return "unknown"
	}
	return name
}

// The user agent is reported by the client. It describes ordinary use and
// proves nothing about a caller that wants to hide.
func (r record) origin() (Origin, string) {
	id, agent := r.Identity, r.Agent
	switch {
	case id.InvokedBy == "cloudformation.amazonaws.com":
		return CloudFormation, ""
	case id.Type == "AWSService" || strings.HasSuffix(id.InvokedBy, ".amazonaws.com") || r.Type == "AwsServiceEvent":
		return Service, ""
	}
	tool := agentName(agent)
	contains := func(parts ...string) bool {
		return slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(agent, p) })
	}
	switch {
	// The AWS provider names Terraform even when OpenTofu runs it.
	case contains("Terraform/", "OpenTofu/", "terraform-provider-"):
		return OpenTofu, tool
	case slices.Contains(strings.Fields(strings.Trim(agent, "[]")), "app/permit"):
		return Permit, ""
	case tool != "":
		return Agent, tool
	case slices.ContainsFunc(pipelineLogins, func(host string) bool { return strings.HasSuffix(id.Session.Web.Provider, host) }):
		return Pipeline, ""
	case strings.Trim(string(r.FromConsole), `"`) == "true", r.Type == "AwsConsoleSignIn", r.Type == "AwsConsoleAction",
		contains("console.amazonaws.com", "signin.amazonaws.com", "AWS Internal"), strings.HasPrefix(strings.TrimPrefix(agent, "["), "Mozilla/"):
		return Console, ""
	case id.Session.InstanceRole != "", workloadPattern.MatchString(r.sessionName()),
		contains("exec-env/AWS_", "awslambda-worker/", "amazon-ssm-agent", "Amazon ECS Agent"):
		return Workload, ""
	case contains("aws-cli/"):
		return CLI, ""
	}
	return SDK, ""
}

// Hosted pipelines log in with an identity token from one of these issuers.
// AWS checks the token, so this is stronger evidence than a user agent.
var pipelineLogins = []string{"oidc-provider/gitlab.com", "oidc-provider/token.actions.githubusercontent.com"}

// The AWS CLI adds one of these codes to its feature list when it runs
// inside a coding agent. See botocore/useragent.py in the AWS CLI source.
var agentCodes = map[string]string{
	"AN": "Claude Code", "AO": "Gemini CLI", "AP": "Codex", "AQ": "Kiro", "AR": "OpenCode",
	"AS": "Antigravity", "AT": "Amp", "AU": "Pi", "AV": "Copilot CLI", "AW": "Cursor",
}

func agentName(userAgent string) string {
	for _, field := range strings.Fields(strings.Trim(userAgent, "[]")) {
		if list, ok := strings.CutPrefix(field, "m/"); ok {
			for _, code := range strings.Split(list, ",") {
				if name := agentCodes[code]; name != "" {
					return name
				}
			}
		}
	}
	return ""
}

func lastSegment(name string) string { return name[strings.LastIndex(name, "/")+1:] }

// Names come from other callers and end up in a terminal.
func printable(s string) string {
	if len(s) > 512 {
		return ""
	}
	for _, c := range s {
		if c < ' ' || c > '~' {
			return ""
		}
	}
	return s
}
