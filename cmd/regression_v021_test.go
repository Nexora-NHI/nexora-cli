package cmd

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/Nexora-NHI/nexora-cli/internal/finding"
)

// Regression: enforcement (--fail-on) must be evaluated against the
// unfiltered finding set. Before the fix, scanExitCode received findings
// already filtered by the reporting threshold, so `--severity critical
// --fail-on low` would exit 0 despite blocking low-severity findings.
func TestScanExitCode_FailOnEvaluatesUnfilteredFindings(t *testing.T) {
	all := []finding.Finding{
		{RuleID: "NXR-GH-001", Severity: finding.SeverityLow},
	}
	// Even if the low finding is filtered out of the display set, the
	// enforcement evaluation over the unfiltered set must return 1.
	filtered := finding.Filter(all, finding.SeverityCritical)
	assert.Empty(t, filtered, "display filter removes the low finding")
	assert.Equal(t, 1, scanExitCode(all, finding.SeverityLow, finding.ScanCoverage{Discovered: 1, Analyzed: 1}),
		"enforcement over unfiltered findings must block")
}

func TestScanExitCode_IncompleteDominates(t *testing.T) {
	cov := finding.ScanCoverage{Discovered: 2, Analyzed: 1, Failed: 1}
	assert.Equal(t, 3, scanExitCode(nil, finding.SeverityCritical, cov))
}

func TestScanExitCode_CleanWhenNothingBlocks(t *testing.T) {
	cov := finding.ScanCoverage{Discovered: 1, Analyzed: 1}
	all := []finding.Finding{{RuleID: "X", Severity: finding.SeverityInfo}}
	assert.Equal(t, 0, scanExitCode(all, finding.SeverityHigh, cov))
}
