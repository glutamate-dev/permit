package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
)

const explainUsage = `permit explain [--json] aws SERVICE OPERATION [OPTIONS]
permit explain [--json] --account ID --region NAME [--cluster NAME] aws SERVICE OPERATION [OPTIONS]

Preview an AWS proxy request offline. Use the saved checkout scope or the
active AWS read session. Supply account and region before aws to try a
hypothetical scope on the host. ECS defaults to all clusters in that case.
Use --cluster - for listing only. No AWS calls, identity checks or grants.
Exit 0 for allowed, 2 for invalid usage, 3 for scope or policy denial.`

// Explanations have an explicit allowlist of fields. Never include a raw
// command, a query, unrecognized names, a profile or the full saved scope.
type awsExplanation struct {
	Offline  bool          `json:"offline"`
	Decision string        `json:"decision"`
	Code     string        `json:"code"`
	Action   string        `json:"action"`
	Rule     string        `json:"rule"`
	Reason   string        `json:"reason"`
	Scope    *explainScope `json:"scope,omitempty"`
	Actions  []string      `json:"iamActions,omitempty"`
	Fields   []string      `json:"fields,omitempty"`
}

type explainScope struct {
	Source     string `json:"source"`
	Region     string `json:"region"`
	Cluster    string `json:"ecsCluster"`
	Account    string `json:"accountSuffix,omitempty"`
	RolePinned bool   `json:"rolePinned,omitempty"`
}

func explainProblem(args []string, rule string, err error) awsExplanation {
	e := awsExplanation{Offline: true, Decision: "deny", Code: requestCode(err), Rule: rule, Action: actionName(args)}
	if e.Code == "usage" {
		e.Decision = "invalid"
	}
	var problem *requestError
	if errors.As(err, &problem) {
		e.Reason = problem.Hint
	}
	return e
}

func (s scope) explainAWS(args []string, source string) awsExplanation {
	cmd, rule, err := s.evaluateAWS(args)
	var e awsExplanation
	if err != nil {
		e = explainProblem(args, rule, err)
	} else {
		key := cmd[0] + " " + cmd[1]
		op, _ := awsOperation(key)
		e = awsExplanation{Offline: true, Decision: "allow", Code: "allow", Action: key, Rule: rule,
			Reason:  "Catalog read matches the permitted options and scope",
			Actions: []string{op.iam}, Fields: strings.Fields(op.fields)}
		if key == summaryKey {
			e.Actions = []string{operations["ecs list-services"].iam, operations["ecs describe-services"].iam}
		}
		if len(cmd) >= 4 && cmd[2] == "--cluster" && cmd[3] == "default" {
			e.Reason += ". The target is the default ECS cluster"
		}
	}
	e.Scope = &explainScope{Source: source, Region: s.Region, Cluster: clusterLabel(s.Cluster)}
	if source == "checkout" || source == "hypothetical" {
		e.Scope.Account = s.Account[8:]
		e.Scope.RolePinned = s.RoleID != ""
	}
	return e
}

// Only ordinary AWS read sessions install this handler. A preview returns
// policy metadata without entering the execution or activity recording path.
func (b broker) handleAWS(args []string, j *journal) ([]byte, error) {
	if len(args) >= 2 && args[0] == "explain" && args[1] == "aws" {
		return json.Marshal(b.explainAWS(args[2:], "session"))
	}
	return b.tracked(args, j)
}

func explain(args []string, w io.Writer) error {
	f := flag.NewFlagSet("explain", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	asJSON := f.Bool("json", false, "")
	var s scope
	f.StringVar(&s.Account, "account", "", "")
	f.StringVar(&s.Region, "region", "", "")
	f.StringVar(&s.Cluster, "cluster", "", "")
	if err := f.Parse(args); errors.Is(err, flag.ErrHelp) {
		_, err = fmt.Fprintln(w, explainUsage)
		return err
	} else if err != nil || f.Arg(0) != "aws" || awsHelpRequest(f.Args()[1:]) {
		return usageError(explainUsage)
	}
	dir := clientDir()
	explicit := false
	f.Visit(func(v *flag.Flag) {
		if v.Name != "json" {
			explicit = true
		}
	})
	if explicit {
		if dir != "" {
			return policyError("Use the active session scope. Hypothetical scopes are host-only")
		}
		s.Profile, s.Cluster = "offline", localCluster(s.Cluster)
		if s.validateLocal() != nil {
			return usageError(explainUsage)
		}
	}

	// Strip local presentation options exactly as the proxy does. In
	// particular, no JMESPath expression crosses the sandbox boundary.
	cmd, _, err := parseOutput(f.Args()[1:])
	if err != nil {
		return explainProblem(f.Args()[1:], "aws.presentation", err).print(w, *asJSON)
	}
	if dir != "" {
		// Avoid sending a preview to an unrelated session. The actual
		// handler is selected by the host independently of this hint.
		if mode := os.Getenv("PERMIT_MODE"); mode != "" && mode != "live" {
			return policyError("Previews require an ordinary AWS read session")
		}
		var data bytes.Buffer
		if err := sendRequest(dir, append([]string{"explain", "aws"}, cmd...), presentation{}, &data); err != nil {
			return err
		}
		var e awsExplanation
		if json.Unmarshal(data.Bytes(), &e) != nil || !e.validReply(cmd) {
			return unavailable
		}
		return e.print(w, *asJSON)
	}
	if explicit {
		return s.explainAWS(cmd, "hypothetical").print(w, *asJSON)
	}
	home, cwd, err := localPaths()
	if err != nil {
		return err
	}
	return explainCheckout(home, cwd, cmd, w, *asJSON)
}

func explainCheckout(home, cwd string, cmd []string, w io.Writer, asJSON bool) error {
	s, err := launchScope(home, cwd)
	if errors.Is(err, errNoSettings) {
		return errors.New("no AWS scope for this directory. Run permit explain --help to preview a hypothetical scope")
	}
	if err != nil {
		return err
	}
	return s.explainAWS(cmd, "checkout").print(w, asJSON)
}

// The session directory is shared with the agent. Reject mismatched or
// malformed replies before printing text. A preview never authorizes a read.
func (e awsExplanation) validReply(cmd []string) bool {
	if !e.Offline || e.Action != actionName(cmd) || e.Scope == nil || e.Scope.Source != "session" ||
		e.Scope.Account != "" || e.Scope.RolePinned || !regionName.MatchString(e.Scope.Region) ||
		e.Rule == "" || e.Reason == "" {
		return false
	}
	for _, c := range e.Rule + e.Reason + e.Scope.Cluster + strings.Join(e.Actions, "") + strings.Join(e.Fields, "") {
		if !unicode.IsPrint(c) {
			return false
		}
	}
	switch e.Code {
	case "allow":
		return e.Decision == "allow" && len(e.Actions) > 0 && len(e.Fields) > 0
	case "usage":
		return e.Decision == "invalid"
	case "scope", "policy":
		return e.Decision == "deny"
	}
	return false
}

// The decision has already been printed on stdout, including for JSON.
type explainedError struct{ *requestError }

func (e explainedError) Unwrap() error { return e.requestError }

func (e awsExplanation) print(w io.Writer, asJSON bool) error {
	var err error
	if asJSON {
		err = json.NewEncoder(w).Encode(e)
	} else {
		var out strings.Builder
		out.WriteString(strings.ToUpper(e.Decision))
		if e.Code != "allow" {
			fmt.Fprintf(&out, " [%s]", e.Code)
		}
		fmt.Fprintf(&out, " · aws %s · %s\n", e.Action, e.Rule)
		fmt.Fprintln(&out, e.Reason)
		if s := e.Scope; s != nil {
			fmt.Fprintf(&out, "Scope · %s", s.Source)
			if s.Account != "" {
				fmt.Fprintf(&out, " · account …%s", s.Account)
			}
			if s.RolePinned {
				out.WriteString(" · role pinned")
			}
			fmt.Fprintf(&out, " · %s · ECS %s\n", s.Region, s.Cluster)
		}
		if len(e.Actions) > 0 {
			fmt.Fprintln(&out, "AWS actions ·", strings.Join(e.Actions, ", "))
			fmt.Fprintln(&out, "Selected fields ·", strings.Join(e.Fields, " "))
		}
		fmt.Fprintln(&out, "Offline preview · no AWS calls · identity and IAM unverified")
		_, err = io.WriteString(w, out.String())
	}
	if err != nil || e.Code == "allow" {
		return err
	}
	return explainedError{&requestError{e.Code, e.Reason}}
}
