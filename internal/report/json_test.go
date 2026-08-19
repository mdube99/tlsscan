package report

import (
	"bytes"
	"encoding/json"
	"testing"

	"tls-scan/internal/scan"
)

func TestJSONAlwaysUsesResultsEnvelope(t *testing.T) {
	for _, results := range [][]scan.Result{
		{{SchemaVersion: "1.0", Target: scan.Target{Host: "one.test", Port: "443"}}},
		{
			{SchemaVersion: "1.0", Target: scan.Target{Host: "one.test", Port: "443"}},
			{SchemaVersion: "1.0", Target: scan.Target{Host: "two.test", Port: "443"}},
		},
	} {
		var output bytes.Buffer
		if err := WriteJSON(&output, results); err != nil {
			t.Fatal(err)
		}
		var decoded struct {
			SchemaVersion string            `json:"schema_version"`
			Results       []json.RawMessage `json:"results"`
		}
		if err := json.Unmarshal(output.Bytes(), &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.SchemaVersion != "1.0" || len(decoded.Results) != len(results) {
			t.Fatalf("unexpected JSON envelope: %s", output.String())
		}
	}
}
