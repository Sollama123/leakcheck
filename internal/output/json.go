package output

import (
	"encoding/json"
	"io"

	"github.com/Sollama123/leakcheck/internal/scan"
)

// RenderJSON writes the stable machine-readable report (schema_version 1).
func RenderJSON(w io.Writer, r *scan.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}
