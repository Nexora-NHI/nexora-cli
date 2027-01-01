package github

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Nexora-NHI/nexora-cli/internal/finding"
)

func TestScanBytes_UnpinnedAction(t *testing.T) {
	data := []byte(`
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
`)
	s := New()
	findings, err := s.ScanBytes(data, ".github/workflows/test.yml")
	require.NoError(t, err)
	assert.True(t, hasRuleID(findings, "NXR-GH-002"))
}

func TestScanBytes_PinnedAction_NoFinding(t *testing.T) {
	data := []byte(`
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
`)
	s := New()
	findings, err := s.ScanBytes(data, ".github/workflows/test.yml")
	require.NoError(t, err)
	assert.False(t, hasRuleID(findings, "NXR-GH-002"))
}

func TestScanBytes_BroadPermissions(t *testing.T) {
	data := []byte(`
on: push
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hello
`)
	s := New()
	findings, err := s.ScanBytes(data, ".github/workflows/test.yml")
	require.NoError(t, err)
	assert.True(t, hasRuleID(findings, "NXR-GH-001"))
}

func TestScanBytes_PRTCheckout(t *testing.T) {
	data := []byte(`
on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          ref: ${{ github.event.pull_request.head.sha }}
`)
	s := New()
	findings, err := s.ScanBytes(data, ".github/workflows/test.yml")
	require.NoError(t, err)
	assert.True(t, hasRuleID(findings, "NXR-GH-003"))
}

func TestScanBytes_SelfHostedRunner(t *testing.T) {
	data := []byte(`
on: push
jobs:
  build:
    runs-on: self-hosted
    steps:
      - run: echo hello
`)
	s := New()
	findings, err := s.ScanBytes(data, ".github/workflows/test.yml")
	require.NoError(t, err)
	assert.True(t, hasRuleID(findings, "NXR-GH-005"))
}

func TestScanBytes_InvalidYAML_ReturnsError(t *testing.T) {
	// A file that cannot be parsed was not scanned. Returning success here
	// would make an unreadable file indistinguishable from a clean one.
	s := New()
	_, err := s.ScanBytes([]byte("{{{{invalid"), ".github/workflows/test.yml")
	require.Error(t, err)
}

func TestScanPathC_CoverageTracksFailures(t *testing.T) {
	dir := t.TempDir()
	wfDir := filepath.Join(dir, ".github", "workflows")
	require.NoError(t, os.MkdirAll(wfDir, 0755))
	good := []byte("name: x")
	bad := []byte("{{{{invalid")
	require.NoError(t, os.WriteFile(filepath.Join(wfDir, "good.yml"), good, 0600))
	require.NoError(t, os.WriteFile(filepath.Join(wfDir, "bad.yml"), bad, 0600))

	s := New()
	_, cov, err := s.ScanPathC(dir)
	require.NoError(t, err)
	assert.Equal(t, 2, cov.Discovered)
	assert.Equal(t, 1, cov.Analyzed)
	assert.Equal(t, 1, cov.Failed)
	assert.False(t, cov.Complete())
	assert.Equal(t, "partial", cov.Status())
	require.Len(t, cov.Issues, 1)
	assert.Contains(t, cov.Issues[0].Scope, "bad.yml")
}

func hasRuleID(findings []finding.Finding, ruleID string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}
