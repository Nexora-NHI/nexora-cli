package cmd

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	gogithub "github.com/google/go-github/v60/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Nexora-NHI/nexora-cli/internal/finding"
	ghscanner "github.com/Nexora-NHI/nexora-cli/internal/scanner/github"
)

func testGitHubClient(t *testing.T, handler http.Handler) *gogithub.Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	client := gogithub.NewClient(srv.Client())
	u, err := url.Parse(srv.URL + "/")
	require.NoError(t, err)
	client.BaseURL = u
	client.UploadURL = u
	return client
}

// Regression: an inaccessible repository (404 on the repository itself)
// must be recorded as a coverage failure — never interpreted as a
// repository with no workflows, which would look like a clean scan.
func TestScanRepoWorkflows_InaccessibleRepoIsCoverageFailure(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"message":"Not Found"}`)
	})
	client := testGitHubClient(t, handler)

	var cov finding.ScanCoverage
	findings, err := scanRepoWorkflows(context.Background(), client, ghscanner.New(), "octo/private", &cov)
	require.NoError(t, err)
	assert.Empty(t, findings)
	assert.Equal(t, 1, cov.Failed, "inaccessible repo must be a coverage failure")
	assert.False(t, cov.Complete())
}

// Regression: a repository that exists but has no workflows directory is a
// successfully assessed absence — no coverage failure, no findings.
func TestScanRepoWorkflows_NoWorkflowsDirIsAssessedAbsence(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/octo/empty" {
			fmt.Fprint(w, `{"full_name":"octo/empty"}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"message":"Not Found"}`)
	})
	client := testGitHubClient(t, handler)

	var cov finding.ScanCoverage
	findings, err := scanRepoWorkflows(context.Background(), client, ghscanner.New(), "octo/empty", &cov)
	require.NoError(t, err)
	assert.Empty(t, findings)
	assert.Equal(t, 0, cov.Failed, "absent workflows dir in an accessible repo is not a failure")
}
