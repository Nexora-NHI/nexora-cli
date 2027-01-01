package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/Nexora-NHI/nexora-cli/internal/audit"
	"github.com/Nexora-NHI/nexora-cli/internal/drift"
)

var (
	driftBaseline string
	driftCurrent  string
	driftOutput   string
)

var driftCmd = &cobra.Command{
	Use:   "drift",
	Short: "Compare two audit snapshots and report what changed",
	Long: `Compare two credential audit snapshots produced by "nexora audit".

Reports new credentials, removed credentials, privilege expansion or
reduction, and risk movement between the two points in time. This is how
you catch the deploy key that gained write access last Tuesday.

Workflow:
  nexora audit github --org my-org --output baseline.json
  # ... time passes ...
  nexora audit github --org my-org --output current.json
  nexora drift --baseline baseline.json --current current.json`,
	PreRunE: func(cmd *cobra.Command, args []string) error {
		if driftBaseline == "" || driftCurrent == "" {
			return fmt.Errorf("--baseline and --current are required")
		}
		return nil
	},
	RunE: runDrift,
}

func loadSnapshot(path string) (*audit.CredentialAudit, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-specified snapshot file; reading it is the command's purpose
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var snap audit.CredentialAudit
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, fmt.Errorf("parse %s: %w (is this a nexora audit JSON file?)", path, err)
	}
	return &snap, nil
}

func runDrift(cmd *cobra.Command, args []string) error {
	baseline, err := loadSnapshot(driftBaseline)
	if err != nil {
		return err
	}
	current, err := loadSnapshot(driftCurrent)
	if err != nil {
		return err
	}

	d := drift.Compare(baseline, current)

	fmt.Println("═══════════════════════════════════════════════════════════")
	fmt.Println("PRIVILEGE DRIFT")
	fmt.Println("═══════════════════════════════════════════════════════════")
	fmt.Printf("Baseline:  %s (%d credentials, audited %s)\n", driftBaseline, len(baseline.Credentials), baseline.AuditedAt.Format("2006-01-02"))
	fmt.Printf("Current:   %s (%d credentials, audited %s)\n\n", driftCurrent, len(current.Credentials), current.AuditedAt.Format("2006-01-02"))

	if d.Empty() {
		fmt.Println("No drift detected. Snapshots are identical.")
		return nil
	}

	fmt.Print(d.Summary())

	if driftOutput != "" {
		data, err := json.MarshalIndent(d, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(driftOutput, data, 0600); err != nil {
			return err
		}
		fmt.Printf("\nDiff written to: %s\n", driftOutput)
	}

	if len(d.ScopeExpanded) > 0 || len(d.RiskIncreased) > 0 {
		fmt.Println("\nPrivilege expanded or risk increased since baseline.")
		os.Exit(1)
	}

	return nil
}

func init() {
	rootCmd.AddCommand(driftCmd)
	driftCmd.Flags().StringVar(&driftBaseline, "baseline", "", "Path to baseline audit JSON")
	driftCmd.Flags().StringVar(&driftCurrent, "current", "", "Path to current audit JSON")
	driftCmd.Flags().StringVar(&driftOutput, "output", "", "Write diff as JSON to file")
}
