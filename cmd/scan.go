package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/Nexora-NHI/nexora-cli/internal/finding"
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Scan for NHI risk patterns",
	Long: `Scan GitHub Actions workflows, Kubernetes manifests, or IaC files for NHI risk patterns.

Exit codes:
  0  scan complete, no findings at or above --fail-on
  1  scan complete, blocking findings present
  2  invalid arguments or execution failure
  3  scan incomplete: some inputs could not be analyzed`,
}

func init() {
	rootCmd.AddCommand(scanCmd)
}

// scanExitCode implements the documented exit-code contract. An incomplete
// scan dominates every other outcome: results that could not be fully
// collected must never look like a clean or complete assessment.
func scanExitCode(findings []finding.Finding, failOn finding.Severity, cov finding.ScanCoverage) int {
	if !cov.Complete() {
		return 3
	}
	for _, f := range findings {
		if f.Severity >= failOn {
			return 1
		}
	}
	return 0
}

func warnCoverage(cov finding.ScanCoverage) {
	if cov.Complete() {
		return
	}
	fmt.Fprintf(os.Stderr, "\nWARNING: scan incomplete (%d of %d inputs analyzed). Results are partial.\n", cov.Analyzed, cov.Discovered)
	for _, issue := range cov.Issues {
		fmt.Fprintf(os.Stderr, "  ! %s: %s\n", issue.Scope, issue.Message)
	}
}

// finishScan applies the shared scan contract: write output, warn on
// partial coverage, exit with the contract code.
//
// displayed carries the findings after the reporting threshold (--severity)
// is applied and is what gets written to output. all carries every finding
// before filtering: enforcement (--fail-on) must be evaluated against the
// unfiltered result set, otherwise a high reporting threshold could hide
// blocking findings from the exit-code evaluation.
func finishScan(cmd *cobra.Command, displayed, all []finding.Finding, cov finding.ScanCoverage, failOn finding.Severity, format, output, bundle string) error {
	if err := writeFindings(cmd, displayed, format, output, bundle, "", cov); err != nil {
		return err
	}
	warnCoverage(cov)
	if code := scanExitCode(all, failOn, cov); code != 0 {
		os.Exit(code)
	}
	return nil
}
