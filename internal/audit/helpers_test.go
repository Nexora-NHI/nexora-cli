package audit

import (
	"testing"
	"time"

	"github.com/google/go-github/v60/github"
)

func sp(s string) *string { return &s }

func TestCalculateSummaryCounts(t *testing.T) {
	a := &GitHubAuditor{thresholds: DefaultThresholds()}
	past := time.Now().Add(-48 * time.Hour)
	future := time.Now().Add(3 * 24 * time.Hour)
	expired := time.Now().Add(-24 * time.Hour)

	creds := []AuditedCredential{
		{Risk: RiskCritical, AgeInDays: 400, LastRotated: nil},
		{Risk: RiskHigh, AgeInDays: 100, DormantDays: 45, ExpiresAt: &future, LastRotated: &past},
		{Risk: RiskMedium, AgeInDays: 10, LastRotated: &past},
		{Risk: RiskLow, AgeInDays: 5, ExpiresAt: &expired},
	}
	s := a.calculateSummary(creds)
	if s.TotalCredentials != 4 {
		t.Errorf("total = %d", s.TotalCredentials)
	}
	if s.CriticalRisk != 1 || s.HighRisk != 1 || s.MediumRisk != 1 || s.LowRisk != 1 {
		t.Errorf("risk counts wrong: %+v", s)
	}
	if s.StaleCount != 2 {
		t.Errorf("stale (>90d) = %d, want 2", s.StaleCount)
	}
	if s.DormantCount != 1 {
		t.Errorf("dormant = %d, want 1", s.DormantCount)
	}
	if s.NeverRotatedCount != 1 {
		t.Errorf("never rotated = %d, want 1", s.NeverRotatedCount)
	}
	if s.ExpiringCount != 1 {
		t.Errorf("expiring = %d, want 1", s.ExpiringCount)
	}
	if s.ExpiredCount != 1 {
		t.Errorf("expired = %d, want 1", s.ExpiredCount)
	}
}

func TestIsHighValueSecretName(t *testing.T) {
	if !isHighValueSecretName("prod_aws_secret_key") {
		t.Errorf("aws secret name must be high value")
	}
	if !isHighValueSecretName("NPM_TOKEN") {
		t.Errorf("npm token must be high value")
	}
	if isHighValueSecretName("harmless_label") {
		t.Errorf("ordinary name must not be high value")
	}
}

func TestSummarizeAppPermissions(t *testing.T) {
	readOnly := summarizeAppPermissions(&github.InstallationPermissions{})
	if readOnly != "read-only" {
		t.Errorf("empty permissions must be read-only, got %q", readOnly)
	}
	write := summarizeAppPermissions(&github.InstallationPermissions{
		Administration: sp("write"),
		Contents:       sp("write"),
		Secrets:        sp("write"),
		Actions:        sp("write"),
	})
	for _, want := range []string{"admin:write", "contents:write", "secrets:write", "actions:write"} {
		if !contains(write, want) {
			t.Errorf("summary %q missing %q", write, want)
		}
	}
	// read-valued permissions must not appear as write
	mixed := summarizeAppPermissions(&github.InstallationPermissions{Contents: sp("read")})
	if mixed != "read-only" {
		t.Errorf("read-only contents must summarize as read-only, got %q", mixed)
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (haystack == needle || len(needle) == 0 || indexOf(haystack, needle) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestRiskOrderAndCompare(t *testing.T) {
	if !riskLessThan(RiskLow, RiskHigh) {
		t.Errorf("low must be less than high")
	}
	if riskLessThan(RiskCritical, RiskLow) {
		t.Errorf("critical must not be less than low")
	}
	if riskLessThan(RiskHigh, RiskHigh) {
		t.Errorf("equal risks are not less-than")
	}
	if riskOrder(RiskLevel("bogus")) != 4 {
		t.Errorf("unknown risk must sort last")
	}
}

func TestAssessCredentialRiskExpiredAndRotation(t *testing.T) {
	a := &GitHubAuditor{thresholds: DefaultThresholds()}
	expired := time.Now().Add(-24 * time.Hour)
	cred := &AuditedCredential{AgeInDays: 10, ExpiresAt: &expired}
	risk, reasons := a.assessCredentialRisk(cred)
	if risk != RiskCritical {
		t.Errorf("expired credential must be critical, got %s", risk)
	}
	joined := ""
	for _, r := range reasons {
		joined += r
	}
	if !contains(joined, "EXPIRED") {
		t.Errorf("expected EXPIRED reason, got %v", reasons)
	}

	rotated := time.Now().Add(-200 * 24 * time.Hour)
	cred2 := &AuditedCredential{AgeInDays: 10, LastRotated: &rotated}
	risk2, _ := a.assessCredentialRisk(cred2)
	if risk2 != RiskHigh {
		t.Errorf("rotation overdue must be high, got %s", risk2)
	}

	used := time.Now().Add(-100 * 24 * time.Hour)
	cred3 := &AuditedCredential{AgeInDays: 10, LastUsedAt: &used}
	risk3, _ := a.assessCredentialRisk(cred3)
	if risk3 != RiskHigh {
		t.Errorf("long-dormant credential must be high, got %s", risk3)
	}
	if cred3.DormantDays < 99 {
		t.Errorf("dormant days not computed: %d", cred3.DormantDays)
	}
}
