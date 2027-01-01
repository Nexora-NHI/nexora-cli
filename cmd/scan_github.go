package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	gogithub "github.com/google/go-github/v60/github"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"golang.org/x/oauth2"

	"github.com/Nexora-NHI/nexora-cli/internal/finding"
	ghscanner "github.com/Nexora-NHI/nexora-cli/internal/scanner/github"
)

var (
	ghOrg       string
	ghRepo      string
	ghToken     string
	ghFormat    string
	ghOutput    string
	ghSeverity  string
	ghFailOn    string
	ghBundle    string
	ghThreshold finding.Severity
	ghFailOnSev finding.Severity
)

var scanGitHubCmd = &cobra.Command{
	Use:   "github",
	Short: "Scan GitHub Actions workflows via the GitHub API",
	Long: `Fetch and scan GitHub Actions workflow files from a repository or organisation.

Requires a GitHub token with 'repo' (or 'public_repo') scope.
Set via --token or GITHUB_TOKEN environment variable.

This is the ONLY command that makes network calls.`,
	PreRunE: func(cmd *cobra.Command, args []string) error {
		if ghOrg == "" && ghRepo == "" {
			return fmt.Errorf("--org or --repo is required")
		}
		tokenFromFlag := ghToken != ""
		if ghToken == "" {
			ghToken = os.Getenv("GITHUB_TOKEN")
		}
		if ghToken == "" {
			return fmt.Errorf("GitHub token required: use --token or set GITHUB_TOKEN")
		}
		if tokenFromFlag {
			log.Warn().Msg("--token flag exposes the token in process list and shell history; prefer GITHUB_TOKEN env var")
		}
		sev, err := parseSeverityFlag(ghSeverity)
		if err != nil {
			return fmt.Errorf("invalid --severity: %w", err)
		}
		ghThreshold = sev
		failOn, err := parseFailOnFlag(ghFailOn)
		if err != nil {
			return fmt.Errorf("invalid --fail-on: %w", err)
		}
		ghFailOnSev = failOn
		return nil
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := context.Background()
		ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: ghToken})
		tc := oauth2.NewClient(ctx, ts)
		client := gogithub.NewClient(tc)

		var repos []string
		if ghRepo != "" {
			repos = append(repos, ghRepo)
		} else {
			log.Info().Str("org", ghOrg).Msg("listing repositories")
			opt := &gogithub.RepositoryListByOrgOptions{ListOptions: gogithub.ListOptions{PerPage: 100}}
			for {
				page, resp, err := client.Repositories.ListByOrg(ctx, ghOrg, opt)
				if err != nil {
					return fmt.Errorf("list repos for org %s: %w", ghOrg, err)
				}
				for _, r := range page {
					repos = append(repos, r.GetFullName())
				}
				if resp.NextPage == 0 {
					break
				}
				opt.Page = resp.NextPage
			}
		}

		scanner := ghscanner.New()
		var allFindings []finding.Finding
		var cov finding.ScanCoverage

		for _, repoFullName := range repos {
			findings, err := scanRepoWorkflows(ctx, client, scanner, repoFullName, &cov)
			if err != nil {
				return err
			}
			allFindings = append(allFindings, findings...)
		}

		finding.Sort(allFindings)
		filtered := finding.Filter(allFindings, ghThreshold)

		return finishScan(cmd, filtered, allFindings, cov, ghFailOnSev, ghFormat, ghOutput, ghBundle)
	},
}

func splitRepo(fullName string) (owner, repo string, err error) {
	parts := strings.Split(fullName, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("expected owner/repo format, got %q", fullName)
	}
	return parts[0], parts[1], nil
}

func init() {
	scanCmd.AddCommand(scanGitHubCmd)
	scanGitHubCmd.Flags().StringVar(&ghOrg, "org", "", "GitHub organisation to scan")
	scanGitHubCmd.Flags().StringVar(&ghRepo, "repo", "", "GitHub repository to scan (owner/repo)")
	scanGitHubCmd.Flags().StringVar(&ghToken, "token", "", "GitHub token (or set GITHUB_TOKEN)")
	scanGitHubCmd.Flags().StringVar(&ghFormat, "format", "table", "output format: table|json|sarif|ocsf")
	scanGitHubCmd.Flags().StringVar(&ghOutput, "output", "", "write output to file (default: stdout)")
	scanGitHubCmd.Flags().StringVar(&ghSeverity, "severity", "info", "minimum severity to report: info|low|medium|high|critical")
	scanGitHubCmd.Flags().StringVar(&ghFailOn, "fail-on", "high", "minimum severity that fails the scan: info|low|medium|high|critical|never")
	scanGitHubCmd.Flags().StringVar(&ghBundle, "bundle", "", "create integrity-checked evidence bundle in this directory")
}

// scanRepoWorkflows fetches and scans every workflow file in one repository,
// recording per-file coverage outcomes. A repository that cannot be accessed
// at all is a coverage failure — never a silent clean result.
func scanRepoWorkflows(ctx context.Context, client *gogithub.Client, scanner *ghscanner.Scanner, repoFullName string, cov *finding.ScanCoverage) ([]finding.Finding, error) {
	owner, repoName, err := splitRepo(repoFullName)
	if err != nil {
		log.Warn().Str("repo", repoFullName).Msg("invalid repo name, skipping")
		return nil, nil
	}
	log.Info().Str("repo", repoFullName).Msg("scanning workflows")

	// Establish repository accessibility first. A 404 from the workflows
	// listing is only meaningful — "the repository has no workflows
	// directory" — when the repository itself is reachable. Otherwise the
	// same 404 would silently reclassify an inaccessible or nonexistent
	// repository as a clean scan target.
	if _, _, err := client.Repositories.Get(ctx, owner, repoName); err != nil {
		var rle *gogithub.RateLimitError
		if errors.As(err, &rle) {
			return nil, fmt.Errorf("GitHub API rate limit exceeded: resets at %s", rle.Rate.Reset.Time)
		}
		cov.RecordFailure(repoFullName, fmt.Sprintf("repository inaccessible: %v", err))
		return nil, nil
	}

	_, dirContents, _, err := client.Repositories.GetContents(ctx, owner, repoName, ".github/workflows", nil)
	if err != nil {
		var rle *gogithub.RateLimitError
		if errors.As(err, &rle) {
			return nil, fmt.Errorf("GitHub API rate limit exceeded: resets at %s", rle.Rate.Reset.Time)
		}
		// A 404 here means the repository has no workflows directory:
		// that is a successfully assessed absence, not a failure.
		var ghErr *gogithub.ErrorResponse
		if errors.As(err, &ghErr) && ghErr.Response != nil && ghErr.Response.StatusCode == 404 {
			return nil, nil
		}
		cov.RecordFailure(repoFullName, fmt.Sprintf("cannot list workflows: %v", err))
		return nil, nil
	}

	var out []finding.Finding
	for _, item := range dirContents {
		if item.GetType() != "file" {
			continue
		}
		name := item.GetName()
		if !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
			continue
		}

		filePath := fmt.Sprintf("%s/%s", repoFullName, item.GetPath())

		fileContent, _, _, err := client.Repositories.GetContents(ctx, owner, repoName, item.GetPath(), nil)
		if err != nil {
			cov.RecordFailure(filePath, fmt.Sprintf("cannot fetch file: %v", err))
			continue
		}

		content, err := fileContent.GetContent()
		if err != nil {
			cov.RecordFailure(filePath, fmt.Sprintf("cannot decode file content: %v", err))
			continue
		}

		findings, err := scanner.ScanBytes([]byte(content), filePath)
		if err != nil {
			cov.RecordFailure(filePath, err.Error())
			continue
		}
		cov.RecordSuccess()
		out = append(out, findings...)
	}
	return out, nil
}
