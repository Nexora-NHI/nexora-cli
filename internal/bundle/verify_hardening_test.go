package bundle

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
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
	outside := filepath.Join(t.TempDir(), "secret.txt")
	os.WriteFile(outside, []byte("outside"), 0600)
	os.Symlink(outside, filepath.Join(dir, "link.json"))

	h256, h512, err := hashFile(outside)
	if err != nil {
		t.Fatal(err)
	}
	entry := FileEntry{Name: "link.json", SHA256: h256, SHA512: h512}
	manifest := Manifest{Files: []FileEntry{entry}}
	manifest.FilesRootHash, _ = computeRootHash(manifest.Files)
	data, _ := json.Marshal(manifest)
	os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0600)

	results, err := Verify(dir)
	if err != nil {
		t.Fatalf("verify should return per-file results, got err=%v", err)
	}
	for _, r := range results {
		if r.File == "link.json" && r.Passed {
			t.Errorf("symlink entry must not pass verification")
		}
	}
}

func TestVerifyMissingFileFails(t *testing.T) {
	dir := writeBundle(t, []FileEntry{{Name: "ghost.json", SHA256: "00", SHA512: "00"}})
	manifest := Manifest{Files: []FileEntry{{Name: "ghost.json", SHA256: "00", SHA512: "00"}}}
	manifest.FilesRootHash, _ = computeRootHash(manifest.Files)
	data, _ := json.Marshal(manifest)
	os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0600)

	results, err := Verify(dir)
	if err != nil {
		t.Fatalf("missing files must produce failed results, not a top-level error: %v", err)
	}
	passedCount := 0
	for _, r := range results {
		if r.File == "ghost.json" && r.Passed {
			passedCount++
		}
	}
	if passedCount != 0 {
		t.Errorf("missing file must not pass verification")
	}
}
