package bundle

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type VerifyResult struct {
	File   string
	Passed bool
	Reason string
}

// safeJoin resolves name inside dir and rejects absolute paths, parent
// traversals, and anything escaping the bundle directory. Manifests are
// untrusted input: without this check a tampered manifest could make the
// verifier hash (and report on) arbitrary files elsewhere on disk.
func safeJoin(dir, name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("empty file name")
	}
	// Separator semantics must not depend on the host platform: a manifest
	// written on one OS can be verified on another. Treat both slash styles
	// as separators for validation, so a backslash traversal written for
	// Windows is rejected on Linux just as a slash traversal is rejected
	// on Windows.
	isSep := func(r rune) bool { return r == '/' || r == 0x5C }
	for _, segment := range strings.FieldsFunc(name, isSep) {
		if segment == ".." {
			return "", fmt.Errorf("path %q escapes bundle directory", name)
		}
	}
	clean := filepath.Clean(name)
	volume := filepath.VolumeName(clean)
	if filepath.IsAbs(clean) || volume != "" || strings.HasPrefix(name, "/") || strings.HasPrefix(name, string(rune(0x5C))) {
		return "", fmt.Errorf("path %q escapes bundle directory", name)
	}
	joined := filepath.Join(dir, clean)
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	absJoined, err := filepath.Abs(joined)
	if err != nil {
		return "", err
	}
	if absJoined != absDir && !strings.HasPrefix(absJoined, absDir+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes bundle directory", name)
	}
	return joined, nil
}

func Verify(dir string) ([]VerifyResult, error) {
	manifestPath := filepath.Join(dir, "manifest.json")
	data, err := os.ReadFile(manifestPath) // #nosec G304 -- constant filename inside the operator-specified bundle directory
	if err != nil {
		return nil, fmt.Errorf("read manifest.json: %w", err)
	}

	var manifest Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("parse manifest.json: %w", err)
	}

	// Duplicate entries undermine the root hash as an integrity aggregate:
	// the same file would be verified twice while another is silently absent.
	seen := make(map[string]bool, len(manifest.Files))
	for _, entry := range manifest.Files {
		if seen[entry.Name] {
			return nil, fmt.Errorf("duplicate manifest entry %q", entry.Name)
		}
		seen[entry.Name] = true
	}

	// An empty manifest verifies nothing: integrity evidence with no
	// entries is not evidence. Likewise a bundle missing its mandatory
	// artifacts is structurally incomplete regardless of hashing.
	if len(manifest.Files) == 0 {
		return nil, fmt.Errorf("manifest contains no file entries")
	}
	for _, required := range []string{"findings.json", "findings.sarif", "findings.ocsf.jsonl", "scan-metadata.json"} {
		if !seen[required] {
			return nil, fmt.Errorf("manifest is missing mandatory entry %q", required)
		}
	}

	results := make([]VerifyResult, 0, len(manifest.Files)+1)

	for _, entry := range manifest.Files {
		path, err := safeJoin(dir, entry.Name)
		if err != nil {
			results = append(results, VerifyResult{
				File:   entry.Name,
				Passed: false,
				Reason: fmt.Sprintf("invalid file name: %v", err),
			})
			continue
		}
		// hashFile follows symlinks. Any symlink in the path — the entry
		// itself or an intermediate directory component — could escape the
		// bundle directory and defeat confinement, so every component must
		// be resolved and the final entry must be a regular file.
		if reason := checkNoSymlinkComponents(dir, path); reason != "" {
			results = append(results, VerifyResult{
				File:   entry.Name,
				Passed: false,
				Reason: reason,
			})
			continue
		}
		info, statErr := os.Lstat(path)
		if statErr == nil && !info.Mode().IsRegular() {
			results = append(results, VerifyResult{
				File:   entry.Name,
				Passed: false,
				Reason: "entry is not a regular file",
			})
			continue
		}

		actual256, actual512, err := hashFile(path)
		if err != nil {
			results = append(results, VerifyResult{
				File:   entry.Name,
				Passed: false,
				Reason: fmt.Sprintf("cannot hash file: %v", err),
			})
			continue
		}

		if actual256 != entry.SHA256 {
			results = append(results, VerifyResult{
				File:   entry.Name,
				Passed: false,
				Reason: fmt.Sprintf("sha256 mismatch: expected %s got %s", entry.SHA256, actual256),
			})
			continue
		}

		if actual512 != entry.SHA512 {
			results = append(results, VerifyResult{
				File:   entry.Name,
				Passed: false,
				Reason: fmt.Sprintf("sha512 mismatch: expected %s got %s", entry.SHA512, actual512),
			})
			continue
		}

		results = append(results, VerifyResult{
			File:   entry.Name,
			Passed: true,
		})
	}

	actualRootHash, err := computeRootHash(manifest.Files)
	if err != nil {
		return results, fmt.Errorf("recompute root hash: %w", err)
	}

	if actualRootHash != manifest.FilesRootHash {
		results = append(results, VerifyResult{
			File:   "manifest.json (root hash)",
			Passed: false,
			Reason: fmt.Sprintf("files_root_hash mismatch: expected %s got %s", manifest.FilesRootHash, actualRootHash),
		})
	} else {
		results = append(results, VerifyResult{
			File:   "manifest.json (root hash)",
			Passed: true,
		})
	}

	return results, nil
}

// checkNoSymlinkComponents walks every path component between dir and path
// and rejects the entry if any of them is a symlink. Lstat on the final
// path alone is insufficient: a symlinked intermediate directory silently
// redirects the resolution outside the bundle.
func checkNoSymlinkComponents(dir, path string) string {
	rel, err := filepath.Rel(dir, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "path escapes bundle directory"
	}
	current := dir
	for _, component := range strings.Split(rel, string(filepath.Separator)) {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if err != nil {
			return "" // missing components are reported by the hash step
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "symlink path components are not accepted"
		}
	}
	return ""
}
