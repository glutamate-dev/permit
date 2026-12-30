package aws

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
)

// Any of these in a response means that more results exist.
var nextPage = []string{"NextToken", "nextToken", "ContinuationToken", "NextContinuationToken", "Marker", "NextMarker",
	"LastEvaluatedTableName", "IsTruncated", "HasMoreStreams", "NextPageToken", "nextPageToken"}

type fieldSet map[string]fieldSet

// A leaf admits only metadata scalars, never an unexpected map or free text.
// Record the catalog path of each rejected value, never the value itself.
func (f fieldSet) filter(v any, path string, omitted map[string]bool) any {
	leaf := len(f) == 0
	switch val := v.(type) {
	case nil:
		return nil
	case []any:
		result := make([]any, 0, len(val))
		for _, item := range val {
			if x := f.filter(item, path, omitted); x != nil {
				result = append(result, x)
			}
		}
		return result
	case map[string]any:
		if leaf {
			break
		}
		result := map[string]any{}
		for k, sub := range f {
			if x := sub.filter(val[k], strings.TrimPrefix(path+"."+k, "."), omitted); x != nil {
				result[k] = x
			}
		}
		return result
	case string:
		if val == "" {
			return nil
		}
		if leaf && metadata.MatchString(val) {
			return val
		}
	case float64, bool:
		if leaf {
			return val
		}
	}
	omitted[path] = true
	return nil
}

func (op Operation) Project(data []byte) ([]byte, error) {
	var raw map[string]any
	if json.Unmarshal(data, &raw) != nil || raw == nil {
		return nil, errors.New("invalid AWS response")
	}
	fields := fieldSet{}
	for _, path := range op.Fields {
		node := fields
		for _, k := range strings.Split(path, ".") {
			if node[k] == nil {
				node[k] = fieldSet{}
			}
			node = node[k]
		}
	}
	omitted := map[string]bool{}
	result := fields.filter(raw, "", omitted).(map[string]any)
	if len(omitted) > 0 {
		result["_permitOmitted"] = slices.Sorted(maps.Keys(omitted))
	}
	for _, k := range nextPage {
		if x := raw[k]; x != nil && x != "" && x != false {
			result["_permitTruncated"] = true
		}
	}
	if dist, ok := raw["DistributionList"].(map[string]any); ok && dist["IsTruncated"] == true {
		result["_permitTruncated"] = true
	}
	if len(result) == 0 {
		return nil, errors.New("no recognized metadata in AWS response")
	}
	return json.Marshal(result)
}
