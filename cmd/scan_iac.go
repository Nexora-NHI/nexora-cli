package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/Nexora-NHI/nexora-cli/internal/finding"
	iacscanner "github.com/Nexora-NHI/nexora-cli/internal/scanner/iac"
)

var (
	iacPath      string
	iacFormat    string
	iacOutput    string
	iacSeverity  string
	iacFailOn    string
	iacThreshold finding.Severity
	iacFailOnSev finding.Severity
)

var scanIaCCmd = &cobra.Command{
	Use:   "iac",
	Short: "Scan IaC files for NHI risk patterns",
	Long:  "Scan local Terraform, CloudFormation, and other IaC files for NHI risk patterns. No network calls are made.",
	PreRunE: func(cmd *cobra.Command, args []string) error {
		if iacPath == "" {
			return fmt.Errorf("--path is required")
		}
		sev, err := parseSeverityFlag(iacSeverity)
		if err != nil {
			return fmt.Errorf("invalid --severity: %w", err)
		}
		iacThreshold = sev
		failOn, err := parseFailOnFlag(iacFailOn)
		if err != nil {
			return fmt.Errorf("invalid --fail-on: %w", err)
		}
		iacFailOnSev = failOn
		return nil
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		scanner := iacscanner.New()
		findings, cov, err := scanner.ScanPathC(iacPath)
		if err != nil {
			return fmt.Errorf("scan failed: %w", err)
		}

		finding.Sort(findings)
		filtered := finding.Filter(findings, iacThreshold)

		return finishScan(cmd, filtered, findings, cov, iacFailOnSev, iacFormat, iacOutput, "")
	},
}

func init() {
	scanCmd.AddCommand(scanIaCCmd)
	scanIaCCmd.Flags().StringVar(&iacPath, "path", "", "path to IaC directory or file")
	scanIaCCmd.Flags().StringVar(&iacFormat, "format", "table", "output format: table|json|sarif|ocsf")
	scanIaCCmd.Flags().StringVar(&iacOutput, "output", "", "write output to file (default: stdout)")
	scanIaCCmd.Flags().StringVar(&iacSeverity, "severity", "info", "minimum severity to report: info|low|medium|high|critical")
	scanIaCCmd.Flags().StringVar(&iacFailOn, "fail-on", "high", "minimum severity that fails the scan: info|low|medium|high|critical|never")
}
