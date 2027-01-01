package github

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/rs/zerolog/log"
	"gopkg.in/yaml.v3"

	"github.com/Nexora-NHI/nexora-cli/internal/finding"
)

const (
	maxFileSize   = 10 * 1024 * 1024
	maxDepth      = 200
	maxNodesTotal = 200_000
)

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
		if !isWorkflowFile(path) {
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
	var all []finding.Finding
	dec := yaml.NewDecoder(bytes.NewReader(data))

	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("yaml parse error: %v", err)
		}
		if !checkNodeLimits(&doc) {
			return nil, fmt.Errorf("yaml document exceeds node limits, not analyzed")
		}
		findings, err := runAllRules(&doc, filePath)
		if err != nil {
			log.Warn().Err(err).Str("file", filePath).Msg("rule error")
		}
		all = append(all, findings...)
	}
	return all, nil
}

func runAllRules(doc *yaml.Node, filePath string) ([]finding.Finding, error) {
	type ruleFunc func(*yaml.Node, string) ([]finding.Finding, error)
	rules := []ruleFunc{
		CheckBroadPermissions,
		CheckUnpinnedActions,
		CheckPRTMisuse,
		CheckHardcodedSecrets,
		CheckSelfHostedRunner,
		CheckTokenExposurePRT,
		CheckUntrustedInputInRun,
		CheckScheduledWritePermissions,
	}

	var all []finding.Finding
	for _, rule := range rules {
		findings, err := rule(doc, filePath)
		if err != nil {
			return all, err
		}
		all = append(all, findings...)
	}
	return all, nil
}

func isWorkflowFile(path string) bool {
	normalized := filepath.ToSlash(path)
	if !strings.HasSuffix(normalized, ".yml") && !strings.HasSuffix(normalized, ".yaml") {
		return false
	}
	return strings.Contains(normalized, ".github/workflows/")
}

func checkNodeLimits(node *yaml.Node) bool {
	count := 0
	return checkNodeLimitsRecursive(node, 0, &count)
}

func checkNodeLimitsRecursive(node *yaml.Node, depth int, count *int) bool {
	if node == nil {
		return true
	}
	*count++
	if depth > maxDepth || *count > maxNodesTotal {
		return false
	}
	for _, child := range node.Content {
		if !checkNodeLimitsRecursive(child, depth+1, count) {
			return false
		}
	}
	return true
}
