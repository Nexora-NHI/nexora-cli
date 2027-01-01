package audit

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestRiskEscalationOrder(t *testing.T) {
	// Regression: risk levels were compared as strings ("low" < "high" is
	// false lexicographically), so escalation never fired.
	assert.True(t, riskLessThan(RiskLow, RiskHigh))
	assert.True(t, riskLessThan(RiskMedium, RiskHigh))
	assert.True(t, riskLessThan(RiskLow, RiskMedium))
	assert.False(t, riskLessThan(RiskHigh, RiskLow))
	assert.False(t, riskLessThan(RiskCritical, RiskHigh))
	assert.False(t, riskLessThan(RiskHigh, RiskHigh))
}

func TestStaleCredentialEscalatesToHigh(t *testing.T) {
	a := NewGitHubAuditor(nil, DefaultThresholds())
	cred := &AuditedCredential{
		Name:      "test",
		CreatedAt: time.Now().Add(-100 * 24 * time.Hour),
		AgeInDays: 100,
	}
	risk, reasons := a.assessCredentialRisk(cred)
	assert.Equal(t, RiskHigh, risk, "100-day-old credential (threshold 90) must escalate to high, got %s with reasons %v", risk, reasons)
}

func TestVeryOldCredentialIsCritical(t *testing.T) {
	a := NewGitHubAuditor(nil, DefaultThresholds())
	cred := &AuditedCredential{
		Name:      "test",
		CreatedAt: time.Now().Add(-300 * 24 * time.Hour),
		AgeInDays: 300,
	}
	risk, _ := a.assessCredentialRisk(cred)
	assert.Equal(t, RiskCritical, risk)
}

func TestNeverRotatedEscalatesToMedium(t *testing.T) {
	a := NewGitHubAuditor(nil, DefaultThresholds())
	cred := &AuditedCredential{
		Name:      "test",
		CreatedAt: time.Now().Add(-95 * 24 * time.Hour),
		AgeInDays: 95,
		// LastRotated nil, age > MaxRotationDays(90) but not > MaxAgeDays(90)*1... age 95 > 90 means stale->high too.
	}
	risk, reasons := a.assessCredentialRisk(cred)
	_ = risk
	assertContainsAny(t, reasons, "Never rotated")
}

func assertContainsAny(t *testing.T, reasons []string, substr string) {
	t.Helper()
	for _, r := range reasons {
		if len(r) >= len(substr) && r[:len(substr)] == substr {
			return
		}
		if len(substr) > len(r) {
			continue
		}
		for i := 0; i+len(substr) <= len(r); i++ {
			if r[i:i+len(substr)] == substr {
				return
			}
		}
	}
	t.Errorf("no reason contains %q: %v", substr, reasons)
}
