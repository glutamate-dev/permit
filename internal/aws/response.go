package aws

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/glutamate-dev/permit/internal/aws/mask"
)

const maxMasked = 50

// Any of these in a response means that more results exist.
var nextPage = []string{"NextToken", "nextToken", "ContinuationToken", "NextContinuationToken", "Marker", "NextMarker",
	"LastEvaluatedTableName", "IsTruncated", "HasMoreStreams", "NextPageToken", "nextPageToken"}

// Truncated reports whether AWS has more results than this response holds.
func Truncated(response map[string]json.RawMessage) bool {
	for _, key := range nextPage {
		switch string(response[key]) {
		case "", "null", `""`, "false":
		default:
			return true
		}
	}
	// CloudFront keeps its marker one level deeper.
	var list struct{ IsTruncated bool }
	return json.Unmarshal(response["DistributionList"], &list) == nil && list.IsTruncated
}

// Masked returns the full response without recognized secrets. Only the
// reviewed names from it may enter history.
func (r Read) Masked(data []byte) ([]byte, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return []byte("{}"), nil // some reads answer only with success
	}
	clean, hidden, err := mask.Response(data, r.Masks)
	if err != nil {
		return nil, err
	}
	var result map[string]json.RawMessage
	if json.Unmarshal(clean, &result) != nil || result == nil {
		return nil, errors.New("invalid AWS response")
	}
	if len(hidden) > 0 {
		if len(hidden) > maxMasked {
			hidden = append(hidden[:maxMasked:maxMasked], "and more")
		}
		if result["_permitMasked"], err = json.Marshal(hidden); err != nil {
			return nil, err
		}
	}
	if Truncated(result) {
		result["_permitTruncated"] = json.RawMessage("true")
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(result); err != nil {
		return nil, err
	}
	return bytes.TrimSpace(out.Bytes()), nil
}
