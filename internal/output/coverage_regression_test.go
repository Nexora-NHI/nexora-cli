package output

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Nexora-NHI/nexora-cli/internal/finding"
)

// Regression: structured coverage must be present in JSON output so
// consumers can distinguish "no findings" from "could not analyze".
func TestWriteJSON_IncludesCoverage(t *testing.T) {
	cov := finding.ScanCoverage{Discovered: 3, Analyzed: 2, Failed: 1,
		Issues: []finding.ScanIssue{{Scope: "a.yml", Message: "parse error"}}}
	var buf bytes.Buffer
	require.NoError(t, WriteJSON(&buf, "s", "v", nil, cov))

	var report struct {
		Coverage struct {
			Discovered int `json:"discovered"`
			Analyzed   int `json:"analyzed"`
			Failed     int `json:"failed"`
			Issues     []struct {
				Scope string `json:"scope"`
			} `json:"issues"`
		} `json:"coverage"`
	}
	require.NoError(t, json.Unmarshal(buf.Bytes(), &report))
	assert.Equal(t, 3, report.Coverage.Discovered)
	assert.Equal(t, 1, report.Coverage.Failed)
	require.Len(t, report.Coverage.Issues, 1)
	assert.Equal(t, "a.yml", report.Coverage.Issues[0].Scope)
}

// Regression: SARIF consumers (GitHub Code Scanning, defensible-evidence
// reviewers) need the same coverage picture embedded in the run.
func TestWriteSARIF_IncludesCoverageInRunProperties(t *testing.T) {
	cov := finding.ScanCoverage{Discovered: 2, Analyzed: 1, Failed: 1}
	var buf bytes.Buffer
	require.NoError(t, WriteSARIF(&buf, "v", nil, cov))

	var log struct {
		Runs []struct {
			Properties struct {
				Coverage struct {
					Discovered int    `json:"discovered"`
					Failed     int    `json:"failed"`
					Status     string `json:"status"`
				} `json:"coverage"`
			} `json:"properties"`
		} `json:"runs"`
	}
	require.NoError(t, json.Unmarshal(buf.Bytes(), &log))
	require.Len(t, log.Runs, 1)
	assert.Equal(t, 2, log.Runs[0].Properties.Coverage.Discovered)
	assert.Equal(t, "partial", log.Runs[0].Properties.Coverage.Status)
}
