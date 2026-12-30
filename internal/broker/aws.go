package broker

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/glutamate-dev/permit/internal/access"
	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
)

// AWS runs approved reads for one host-selected scope. The credentialed
// caller stays private to the broker.
type AWS struct {
	aws.Scope
	call awscli.Reader
}

func NewAWS(s aws.Scope, call func(...string) ([]byte, error)) AWS { return AWS{Scope: s, call: call} }

// Tracked runs one AWS request against a fixed scope.
func (b AWS) Tracked(args []string, j *audit.Journal) ([]byte, error) {
	return b.Handle(append([]string{"aws"}, args...), j)
}

// Handle accepts requests in their wire form, including rules and explain.
func (b AWS) Handle(args []string, j *audit.Journal) ([]byte, error) {
	login := b.Scope
	login.Cluster, login.Preset, login.Deny = "", "", ""
	c := &clients{ctx: context.Background(), aws: map[aws.Scope]AWS{login: b}}
	load := func() access.Grants { return access.Grants{AWS: &b.Scope} }
	return (binding{ctx: c.ctx, load: load, clients: c}).handle(args, j)
}

func (b AWS) runApproved(cmd []string) ([]byte, error) {
	if cmd[0] == "ecs" && cmd[1] == "service-status" {
		b.Cluster = cmd[3]
		return b.serviceStatus()
	}
	return b.checkedRead(cmd)
}

// maskedRead returns a catalogued read in full, without recognized secrets.
func (b AWS) maskedRead(r aws.Read) ([]byte, error) {
	if _, err := b.verifyIdentity(); err != nil {
		return nil, err
	}
	data, err := b.call(r.Command...)
	if err != nil {
		return nil, err
	}
	return r.Masked(data)
}

// cmd must be constructed by the broker after validation.
func (b AWS) checkedRead(cmd []string) ([]byte, error) {
	if _, err := b.verifyIdentity(); err != nil {
		return nil, err
	}
	if cmd[0] == "sts" {
		return json.Marshal(map[string]string{"Account": b.Account})
	}
	data, err := b.call(cmd...)
	if err != nil {
		return nil, err
	}
	op, _ := aws.Lookup(cmd[0] + " " + cmd[1])
	return op.Project(data)
}

// Use only validated service names from the pinned cluster. Tasks can change
// between requests, so missing descriptions are explicitly unknown.
func (b AWS) serviceStatus() ([]byte, error) {
	data, err := b.checkedRead([]string{"ecs", "list-services", "--cluster", b.Cluster})
	if err != nil {
		return nil, err
	}
	var list struct {
		ARNs      []string `json:"serviceArns"`
		Truncated bool     `json:"_permitTruncated"`
		Omitted   []string `json:"_permitOmitted"`
	}
	invalid := errors.New("unexpected ECS inventory response")
	if json.Unmarshal(data, &list) != nil || list.ARNs == nil || len(list.ARNs) > 100 || len(list.Omitted) > 0 {
		return nil, invalid
	}
	prefix := "arn:aws:ecs:" + b.Region + ":" + b.Account + ":service/"
	names := make([]string, 0, len(list.ARNs))
	seen := map[string]bool{}
	for _, arn := range list.ARNs {
		id, ok := strings.CutPrefix(arn, prefix)
		name := strings.TrimPrefix(id, b.Cluster+"/")
		if !ok || !aws.SimpleID.MatchString(name) || seen[name] {
			return nil, invalid
		}
		names = append(names, name)
		seen[name] = true
	}
	slices.Sort(names)
	type counts struct {
		Name    string `json:"serviceName"`
		Status  string `json:"status"`
		Running *int   `json:"runningCount"`
		Desired *int   `json:"desiredCount"`
		Pending *int   `json:"pendingCount"`
	}
	result := make([]counts, 0, len(names))
	missing := []string{}
	omitted := false
	for batch := range slices.Chunk(names, 10) {
		cmd := append([]string{"ecs", "describe-services", "--cluster", b.Cluster, "--services"}, batch...)
		data, err = b.checkedRead(cmd)
		if err != nil {
			return nil, err
		}
		var page struct {
			Services []counts
			Omitted  []string `json:"_permitOmitted"`
		}
		if json.Unmarshal(data, &page) != nil {
			return nil, invalid
		}
		omitted = omitted || slices.Contains(page.Omitted, "services.status")
		byName := map[string]counts{}
		for _, v := range page.Services {
			if !slices.Contains(batch, v.Name) || byName[v.Name].Name != "" {
				return nil, invalid
			}
			byName[v.Name] = v
		}
		for _, name := range batch {
			v, ok := byName[name]
			if !ok || v.Running == nil || v.Desired == nil || v.Pending == nil {
				missing = append(missing, name)
				continue
			}
			result = append(result, v)
		}
	}
	summary := map[string]any{"cluster": b.Cluster, "services": result, "unknown": missing, "_permitTruncated": list.Truncated}
	if omitted {
		summary["_permitOmitted"] = []string{"services.status"}
	}
	return json.Marshal(summary)
}

func (b AWS) connection() awscli.Client         { return awscli.Client{Scope: b.Scope, Call: b.call} }
func (b AWS) verifyIdentity() (aws.Role, error) { return b.connection().VerifyIdentity() }
