package report

import (
	"encoding/json"
	"io"

	"tls-scan/internal/scan"
)

type document struct {
	SchemaVersion string        `json:"schema_version"`
	Results       []scan.Result `json:"results"`
}

func WriteJSON(writer io.Writer, results []scan.Result) error {
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	return encoder.Encode(document{SchemaVersion: "1.0", Results: results})
}
