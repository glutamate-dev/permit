package bounded

import (
	"bytes"
	"errors"
)

const MaxOutput = 8 << 20

type Output struct{ Buffer bytes.Buffer }

func (w *Output) Write(p []byte) (int, error) {
	if len(p) > MaxOutput-w.Buffer.Len() {
		return 0, errors.New("response too large")
	}
	return w.Buffer.Write(p)
}
