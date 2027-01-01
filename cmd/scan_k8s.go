package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/Nexora-NHI/nexora-cli/internal/finding"
	k8sscanner "github.com/Nexora-NHI/nexora-cli/internal/scanner/k8s"
)

var (
	k8sPath      string
	k8sFormat    string
	k8sOutput    string
	k8sSeverity  string
	k8sFailOn    string
	k8sThreshold finding.Severity
	k8sFailOnSev finding.Severity
)

var scanK8sCmd = &cobra.Command{
	Use:   "k8s",
	Short: "Scan Kubernetes manifests for NHI risk patterns",
	Long:  "Scan local Kubernetes YAML manifests for NHI risk patterns. No network calls are made.",
	PreRunE: func(cmd *cobra.Command, args []string) error {
		if k8sPath == "" {
			return fmt.Errorf("--path is required")
		}
		sev, err := parseSeverityFlag(k8sSeverity)
		if err != nil {
			return fmt.Errorf("invalid --severity: %w", err)
		}
		k8sThreshold = sev
		failOn, err := parseFailOnFlag(k8sFailOn)
		if err != nil {
			return fmt.Errorf("invalid --fail-on: %w", err)
		}
		k8sFailOnSev = failOn
		return nil
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		scanner := k8sscanner.New()
		findings, cov, err := scanner.ScanPathC(k8sPath)
		if err != nil {
			return fmt.Errorf("scan failed: %w", err)
		}

		finding.Sort(findings)
		filtered := finding.Filter(findings, k8sThreshold)

		return finishScan(cmd, filtered, findings, cov, k8sFailOnSev, k8sFormat, k8sOutput, "")
	},
}

func init() {
	scanCmd.AddCommand(scanK8sCmd)
	scanK8sCmd.Flags().StringVar(&k8sPath, "path", "", "path to Kubernetes manifests directory or file")
	scanK8sCmd.Flags().StringVar(&k8sFormat, "format", "table", "output format: table|json|sarif|ocsf")
	scanK8sCmd.Flags().StringVar(&k8sOutput, "output", "", "write output to file (default: stdout)")
	scanK8sCmd.Flags().StringVar(&k8sSeverity, "severity", "info", "minimum severity to report: info|low|medium|high|critical")
	scanK8sCmd.Flags().StringVar(&k8sFailOn, "fail-on", "high", "minimum severity that fails the scan: info|low|medium|high|critical|never")
}
