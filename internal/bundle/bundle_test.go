package bundle

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Nexora-NHI/nexora-cli/internal/finding"
)

func TestWriteAndVerify(t *testing.T) {
	dir := t.TempDir()
	findings := []finding.Finding{
		{
			RuleID:      "NXR-GH-001",
			Severity:    finding.SeverityHigh,
			Title:       "Test finding",
			Description: "Test description",
			FilePath:    "test.yml",
			LineStart:   1,
			Fingerprint: "abc123",
		},
	}

	err := Write(dir, "test-scan-id", "dev", findings, finding.ScanCoverage{})
	require.NoError(t, err)

	for _, name := range []string{"findings.json", "findings.sarif", "findings.ocsf.jsonl", "scan-metadata.json", "manifest.json"} {
		_, err := os.Stat(filepath.Join(dir, name))
		assert.NoError(t, err, "expected file %s to exist", name)
	}

	results, err := Verify(dir)
	require.NoError(t, err)
	for _, r := range results {
		assert.True(t, r.Passed, "expected %s to pass verification, got: %s", r.File, r.Reason)
	}
}

func TestVerify_TamperedFile(t *testing.T) {
	dir := t.TempDir()
	err := Write(dir, "test-scan-id", "dev", nil, finding.ScanCoverage{})
	require.NoError(t, err)

	err = os.WriteFile(filepath.Join(dir, "findings.json"), []byte("tampered"), 0o600)
	require.NoError(t, err)

	results, err := Verify(dir)
	require.NoError(t, err)

	failed := false
	for _, r := range results {
		if r.File == "findings.json" && !r.Passed {
			failed = true
		}
	}
	assert.True(t, failed, "expected findings.json to fail verification after tampering")
}

func TestManifestHasRequiredFields(t *testing.T) {
	dir := t.TempDir()
	err := Write(dir, "", "dev", nil, finding.ScanCoverage{})
	require.NoError(t, err)

	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	require.NoError(t, err)

	var m Manifest
	require.NoError(t, json.Unmarshal(data, &m))
	assert.NotEmpty(t, m.ScanID)
	assert.NotEmpty(t, m.ScanTimestampUTC)
	assert.NotEmpty(t, m.FilesRootHash)
	assert.Len(t, m.Files, 4)
}

func TestVerifyRejectsPathTraversal(t *testing.T) {
	// Build a genuine bundle so the mandatory-entry set is satisfied, then
	// inject traversal entries into its manifest.
	dir := t.TempDir()
	require.NoError(t, Write(dir, "test-scan-id", "dev", nil, finding.ScanCoverage{}))

	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	require.NoError(t, err)
	var m Manifest
	require.NoError(t, json.Unmarshal(data, &m))

	m.Files = append(m.Files,
		FileEntry{Name: "../../../etc/passwd", SHA256: "x", SHA512: "y"},
		FileEntry{Name: `..\..\evil`, SHA256: "x", SHA512: "y"},
	)
	m.FilesRootHash, err = computeRootHash(m.Files)
	require.NoError(t, err)
	out, err := json.Marshal(m)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "manifest.json"), out, 0o600))

	results, err := Verify(dir)
	require.NoError(t, err)
	traversalSeen := 0
	for _, r := range results {
		if r.File == "../../../etc/passwd" || r.File == `..\..\evil` {
			traversalSeen++
			assert.False(t, r.Passed)
			assert.Contains(t, r.Reason, "invalid file name", "traversal entries must be rejected, got: %s", r.Reason)
		}
	}
	assert.Equal(t, 2, traversalSeen, "both traversal entries must produce results")
}
