package iac

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rs/zerolog/log"

	"github.com/Nexora-NHI/nexora-cli/internal/finding"
)

const maxFileSize = 10 * 1024 * 1024

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) ScanPath(root string) ([]finding.Finding, error) {
	findings, _, err := s.ScanPathC(root)
	return findings, err
}

// ScanPathC scans a path tree and reports coverage: which files were
// analyzed and which could not be. Results from an incomplete scan must
// not be treated as a complete assessment.
func (s *Scanner) ScanPathC(root string) ([]finding.Finding, finding.ScanCoverage, error) {
	var all []finding.Finding
	var cov finding.ScanCoverage
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			cov.RecordFailure(path, fmt.Sprintf("walk error: %v", err))
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !isIaCFile(path) {
			return nil
		}
		findings, scanErr := s.ScanFile(path)
		if scanErr != nil {
			cov.RecordFailure(path, scanErr.Error())
			return nil
		}
		cov.RecordSuccess()
		all = append(all, findings...)
		return nil
	})
	return all, cov, err
}

func (s *Scanner) ScanFile(filePath string) ([]finding.Finding, error) {
	info, err := os.Stat(filePath)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", filePath, err)
	}
	if info.Size() > maxFileSize {
		return nil, fmt.Errorf("file size %d bytes exceeds limit, not analyzed", info.Size())
	}
	data, err := os.ReadFile(filePath) // #nosec G304 -- filePath is the operator-specified scan target; reading it is this tool's documented purpose
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", filePath, err)
	}
	return s.ScanBytes(data, filePath)
}

func (s *Scanner) ScanBytes(data []byte, filePath string) ([]finding.Finding, error) {
	type ruleFunc func([]byte, string) ([]finding.Finding, error)
	rules := []ruleFunc{
		CheckIAMWildcardAction,
		CheckHardcodedCredentials,
		CheckIAMTrustPolicyTooBroad,
		CheckResourceWildcardWithBroadActions,
	}

	var all []finding.Finding
	for _, rule := range rules {
		findings, err := rule(data, filePath)
		if err != nil {
			log.Warn().Err(err).Str("file", filePath).Msg("rule error")
			continue
		}
		all = append(all, findings...)
	}
	return all, nil
}

func isIaCFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".tf" || ext == ".json" || ext == ".yaml" || ext == ".yml"
}
