package bundle

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Nexora-NHI/nexora-cli/internal/finding"
)

func writeBundle(t *testing.T, entries []FileEntry) string {
	t.Helper()
	dir := t.TempDir()
	manifest := Manifest{Files: entries}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestVerifyRejectsDuplicateEntries(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "report.json")
	os.WriteFile(target, []byte("{}"), 0600)

	h256, h512, err := hashFile(target)
	if err != nil {
		t.Fatal(err)
	}
	entry := FileEntry{Name: "report.json", SHA256: h256, SHA512: h512}

	manifest := Manifest{Files: []FileEntry{entry, entry}}
	manifest.FilesRootHash, err = computeRootHash(manifest.Files)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(manifest)
	os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0600)

	_, err = Verify(dir)
	if err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate manifest entries must be rejected, got err=%v", err)
	}
}

func TestVerifyRejectsSymlinkEntries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires privileges on Windows")
	}
	dir := t.TempDir()
	if err := Write(dir, "test-scan-id", "dev", nil, finding.ScanCoverage{}); err != nil {
		t.Fatal(err)
	}

	outside := filepath.Join(t.TempDir(), "secret.txt")
	os.WriteFile(outside, []byte("outside"), 0600)
	os.Remove(filepath.Join(dir, "findings.json"))
	os.Symlink(outside, filepath.Join(dir, "findings.json"))

	h256, h512, err := hashFile(outside)
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	for i, e := range m.Files {
		if e.Name == "findings.json" {
			m.Files[i] = FileEntry{Name: "findings.json", SHA256: h256, SHA512: h512}
		}
	}
	m.FilesRootHash, _ = computeRootHash(m.Files)
	out, _ := json.Marshal(m)
	os.WriteFile(filepath.Join(dir, "manifest.json"), out, 0600)

	results, err := Verify(dir)
	if err != nil {
		t.Fatalf("verify should return per-file results, got err=%v", err)
	}
	for _, r := range results {
		if r.File == "findings.json" && r.Passed {
			t.Errorf("symlink entry must not pass verification")
		}
	}
}

func TestVerifyMissingFileFails(t *testing.T) {
	dir := t.TempDir()
	if err := Write(dir, "test-scan-id", "dev", nil, finding.ScanCoverage{}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "findings.json")); err != nil {
		t.Fatal(err)
	}

	results, err := Verify(dir)
	if err != nil {
		t.Fatalf("missing files must produce failed results, not a top-level error: %v", err)
	}
	for _, r := range results {
		if r.File == "findings.json" && r.Passed {
			t.Errorf("missing file must not pass verification")
		}
	}
}

func TestVerifyRejectsEmptyManifest(t *testing.T) {
	dir := writeBundle(t, nil)
	if _, err := Verify(dir); err == nil || !strings.Contains(err.Error(), "no file entries") {
		t.Errorf("empty manifest must be rejected, got err=%v", err)
	}
}

func TestVerifyRejectsMissingMandatoryEntry(t *testing.T) {
	dir := writeBundle(t, []FileEntry{{Name: "findings.json", SHA256: "00", SHA512: "00"}})
	if _, err := Verify(dir); err == nil || !strings.Contains(err.Error(), "mandatory entry") {
		t.Errorf("manifest without mandatory entries must be rejected, got err=%v", err)
	}
}

func TestVerifyRejectsIntermediateSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires privileges on Windows")
	}
	dir := t.TempDir()
	if err := Write(dir, "test-scan-id", "dev", nil, finding.ScanCoverage{}); err != nil {
		t.Fatal(err)
	}

	// Replace a would-be intermediate directory component with a symlink
	// pointing outside the bundle, then reference a file through it.
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "payload"), []byte("x"), 0600)
	os.Symlink(outside, filepath.Join(dir, "subdir"))

	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	h256, h512, err := hashFile(filepath.Join(outside, "payload"))
	if err != nil {
		t.Fatal(err)
	}
	m.Files = append(m.Files, FileEntry{Name: "subdir/payload", SHA256: h256, SHA512: h512})
	m.FilesRootHash, _ = computeRootHash(m.Files)
	out, _ := json.Marshal(m)
	os.WriteFile(filepath.Join(dir, "manifest.json"), out, 0600)

	results, err := Verify(dir)
	if err != nil {
		t.Fatalf("verify should return per-file results, got err=%v", err)
	}
	for _, r := range results {
		if r.File == "subdir/payload" {
			if r.Passed {
				t.Errorf("entry through intermediate symlink must not pass verification")
			}
			if !strings.Contains(r.Reason, "symlink") {
				t.Errorf("rejection should mention symlink, got: %s", r.Reason)
			}
			return
		}
	}
	t.Errorf("no result produced for intermediate-symlink entry")
}

func TestVerifyRejectsNonRegularFile(t *testing.T) {
	dir := t.TempDir()
	if err := Write(dir, "test-scan-id", "dev", nil, finding.ScanCoverage{}); err != nil {
		t.Fatal(err)
	}

	// A directory named like a bundle entry is not a regular file.
	os.Mkdir(filepath.Join(dir, "somedir"), 0700)

	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	m.Files = append(m.Files, FileEntry{Name: "somedir", SHA256: "00", SHA512: "00"})
	m.FilesRootHash, _ = computeRootHash(m.Files)
	out, _ := json.Marshal(m)
	os.WriteFile(filepath.Join(dir, "manifest.json"), out, 0600)

	results, err := Verify(dir)
	if err != nil {
		t.Fatalf("verify should return per-file results, got err=%v", err)
	}
	for _, r := range results {
		if r.File == "somedir" {
			if r.Passed {
				t.Errorf("non-regular file entry must not pass verification")
			}
			return
		}
	}
	t.Errorf("no result produced for non-regular file entry")
}
