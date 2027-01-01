package bundle

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Nexora-NHI/nexora-cli/internal/finding"
)

// Regression: evidence bundle metadata must carry structured scan coverage,
// so a reviewer can distinguish "no findings" from "could not analyze"
// without trusting the scan invocation context.
func TestBundleMetadataIncludesCoverage(t *testing.T) {
	dir := t.TempDir()
	cov := finding.ScanCoverage{Discovered: 4, Analyzed: 3, Failed: 1,
		Issues: []finding.ScanIssue{{Scope: "bad.yml", Message: "yaml parse error"}}}
	if err := Write(dir, "scan-cov", "dev", nil, cov); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(filepath.Join(dir, "scan-metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	var meta ScanMetadata
	if err := json.Unmarshal(data, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.Coverage.Discovered != 4 || meta.Coverage.Failed != 1 {
		t.Errorf("coverage not preserved in evidence metadata: %+v", meta.Coverage)
	}
	if len(meta.Coverage.Issues) != 1 || meta.Coverage.Issues[0].Scope != "bad.yml" {
		t.Errorf("coverage issues not preserved: %+v", meta.Coverage.Issues)
	}
}
