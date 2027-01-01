package k8s

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Nexora-NHI/nexora-cli/internal/finding"
)

func hasRuleID(findings []finding.Finding, ruleID string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

func TestScanBytes_ClusterAdmin(t *testing.T) {
	data := []byte(`
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: bad-binding
subjects:
  - kind: ServiceAccount
    name: my-sa
    namespace: default
roleRef:
  kind: ClusterRole
  name: cluster-admin
  apiGroup: rbac.authorization.k8s.io
`)
	s := New()
	findings, err := s.ScanBytes(data, "crb.yaml")
	require.NoError(t, err)
	assert.True(t, hasRuleID(findings, "NXR-K8S-001"))
}

func TestScanBytes_WildcardRBAC(t *testing.T) {
	data := []byte(`
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: bad-role
rules:
  - verbs: ["*"]
    resources: ["secrets"]
    apiGroups: [""]
`)
	s := New()
	findings, err := s.ScanBytes(data, "role.yaml")
	require.NoError(t, err)
	assert.True(t, hasRuleID(findings, "NXR-K8S-004"))
}

func TestScanBytes_MultiDoc(t *testing.T) {
	data := []byte(`
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: bad
subjects:
  - kind: ServiceAccount
    name: sa
    namespace: default
roleRef:
  kind: ClusterRole
  name: cluster-admin
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: sa
  namespace: default
`)
	s := New()
	findings, err := s.ScanBytes(data, "multi.yaml")
	require.NoError(t, err)
	assert.True(t, hasRuleID(findings, "NXR-K8S-001"))
}

func TestScanBytes_InvalidYAML_ReturnsError(t *testing.T) {
	// A file that cannot be parsed was not scanned. Returning success here
	// would make an unreadable file indistinguishable from a clean one.
	s := New()
	_, err := s.ScanBytes([]byte("{{{{invalid"), "bad.yaml")
	require.Error(t, err)
}

func TestScanPathC_CoverageTracksFailures(t *testing.T) {
	dir := t.TempDir()
	good := []byte("name: x\n")
	bad := []byte("{{{{invalid")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "good.yml"), good, 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "bad.yml"), bad, 0600))

	s := New()
	_, cov, err := s.ScanPathC(dir)
	require.NoError(t, err)
	assert.Equal(t, 2, cov.Discovered)
	assert.Equal(t, 1, cov.Analyzed)
	assert.Equal(t, 1, cov.Failed)
	assert.False(t, cov.Complete())
	assert.Equal(t, "partial", cov.Status())
	require.Len(t, cov.Issues, 1)
	assert.Contains(t, cov.Issues[0].Scope, "bad.yml")
}
