package aws

import (
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
)

// WritePolicy emits a starting point for the selected reads. An IAM
// statement cannot implement Permit projections or per-argument checks.
func (s Scope) WritePolicy(w io.Writer, region string) error {
	if len(region) > 64 || !RegionName.MatchString(region) {
		return errors.New("expected an AWS region")
	}
	var regional, global []string
	for key, op := range s.Reads() {
		service, _, _ := strings.Cut(key, " ")
		switch {
		case service == "sts" || key == SummaryKey:
			// Identity checks need no template grant. The summary is
			// composed of two reads already listed in this snapshot.
			continue
		case service == "iam", service == "route53", service == "cloudfront", service == "s3api":
			global = append(global, op.IAM)
		default:
			regional = append(regional, op.IAM)
		}
	}
	var statements []map[string]any
	if len(regional) > 0 {
		slices.Sort(regional)
		statements = append(statements, map[string]any{"Sid": "RegionalInventory", "Effect": "Allow", "Resource": "*", "Action": slices.Compact(regional),
			"Condition": map[string]any{"StringEquals": map[string]string{"aws:RequestedRegion": region}}})
	}
	if len(global) > 0 {
		slices.Sort(global)
		statements = append(statements, map[string]any{"Sid": "GlobalInventory", "Effect": "Allow", "Resource": "*", "Action": slices.Compact(global)})
	}
	if len(statements) == 0 {
		return errors.New("no AWS actions to include for this selection")
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{"Version": "2012-10-17", "Statement": statements})
}
