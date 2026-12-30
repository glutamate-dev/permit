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
	login.Cluster, login.Deny = "", ""
	c := &clients{ctx: context.Background(), aws: map[aws.Scope]AWS{login: b}}
	load := func() access.Grants { return access.Grants{AWS: &b.Scope} }
	return (binding{ctx: c.ctx, load: load, clients: c}).handle(args, j)
}

// checked verifies the login before every service call.
func (b AWS) checked(args ...string) ([]byte, error) {
	if _, err := b.verifyIdentity(); err != nil {
		return nil, err
	}
	return b.call(args...)
}

// read runs a compiled request. Its answer is all that the caller gets.
func (b AWS) read(r aws.Read) ([]byte, error) {
	switch r.Key() {
	case aws.IdentityKey:
		if _, err := b.verifyIdentity(); err != nil {
			return nil, err
		}
		return json.Marshal(map[string]string{"Account": b.Account})
	case aws.SummaryKey:
		return b.serviceStatus(r.Command[3])
	}
	data, err := b.checked(r.Command...)
	if err != nil {
		return nil, err
	}
	return r.Masked(data)
}

// Use only validated service names from the named cluster. Tasks can change
// between requests, so missing descriptions are explicitly unknown.
func (b AWS) serviceStatus(cluster string) ([]byte, error) {
	data, err := b.checked("ecs", "list-services", "--cluster", cluster)
	if err != nil {
		return nil, err
	}
	invalid := errors.New("unexpected ECS inventory response")
	var list struct {
		ARNs []string `json:"serviceArns"`
	}
	var page map[string]json.RawMessage
	if json.Unmarshal(data, &list) != nil || json.Unmarshal(data, &page) != nil || list.ARNs == nil || len(list.ARNs) > 100 {
		return nil, invalid
	}
	names := make([]string, 0, len(list.ARNs))
	seen := map[string]bool{}
	for _, arn := range list.ARNs {
		id, ok := strings.CutPrefix(arn, b.ECSPrefix()+"service/")
		name := strings.TrimPrefix(id, cluster+"/")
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
	for batch := range slices.Chunk(names, 10) {
		data, err := b.checked(append([]string{"ecs", "describe-services", "--cluster", cluster, "--services"}, batch...)...)
		if err != nil {
			return nil, err
		}
		var page struct{ Services []counts }
		if json.Unmarshal(data, &page) != nil {
			return nil, invalid
		}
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
	return json.Marshal(map[string]any{"cluster": cluster, "services": result, "unknown": missing, "_permitTruncated": aws.Truncated(page)})
}

func (b AWS) connection() awscli.Client         { return awscli.Client{Scope: b.Scope, Call: b.call} }
func (b AWS) verifyIdentity() (aws.Role, error) { return b.connection().VerifyIdentity() }
