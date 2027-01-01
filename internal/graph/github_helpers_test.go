package graph

import (
	"testing"

	"github.com/google/go-github/v60/github"
)

func strptr(s string) *string { return &s }

func TestAssessAppRisk(t *testing.T) {
	cases := []struct {
		name     string
		inst     *github.Installation
		expected RiskLevel
	}{
		{
			name:     "all repositories is high",
			inst:     &github.Installation{RepositorySelection: strptr("all")},
			expected: RiskHigh,
		},
		{
			name: "admin write is critical",
			inst: &github.Installation{
				RepositorySelection: strptr("selected"),
				Permissions:         &github.InstallationPermissions{Administration: strptr("write")},
			},
			expected: RiskCritical,
		},
		{
			name: "secrets write is high",
			inst: &github.Installation{
				RepositorySelection: strptr("selected"),
				Permissions:         &github.InstallationPermissions{Secrets: strptr("write")},
			},
			expected: RiskHigh,
		},
		{
			name:     "plain selected installation is medium",
			inst:     &github.Installation{RepositorySelection: strptr("selected")},
			expected: RiskMedium,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := assessAppRisk(tc.inst); got != tc.expected {
				t.Errorf("got %s want %s", got, tc.expected)
			}
		})
	}
}

func TestExtractAppPermissions(t *testing.T) {
	perms := &github.InstallationPermissions{
		Administration: strptr("write"),
		Contents:       strptr("read"),
		Secrets:        strptr("write"),
		Actions:        strptr("write"),
	}
	got := extractAppPermissions(perms)
	want := map[string]bool{
		"administration:write": true,
		"contents:read":        true,
		"secrets:write":        true,
		"actions:write":        true,
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for _, p := range got {
		if !want[p] {
			t.Errorf("unexpected permission %q", p)
		}
	}
}

func TestAssessSecretRisk(t *testing.T) {
	if got := assessSecretRisk("AWS_SECRET_ACCESS_KEY"); got != RiskCritical {
		t.Errorf("high-value secret name must be critical, got %s", got)
	}
	if got := assessSecretRisk("my_random_value"); got != RiskHigh {
		t.Errorf("ordinary secret must be high, got %s", got)
	}
}
