package bounded

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

// DecodeJSON accepts exactly one value of the expected shape. Callers bound
// the input size before decoding a private record or a protocol message.
func DecodeJSON(data []byte, target any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if !utf8.Valid(data) || dec.Decode(target) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid or unexpected JSON data")
	}
	return nil
}
