package report

import (
	"encoding/json"
	"io"
)

// WriteJSON renders the canonical JSON export: stable field order (Go struct
// order), sorted map keys, trailing newline. Identical models produce identical
// bytes.
func WriteJSON(w io.Writer, r Report) error {
	r = withDefaultRedactions(r)
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}
