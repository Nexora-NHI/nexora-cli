package drift

import (
	"strings"
	"testing"
	"time"

	"github.com/Nexora-NHI/nexora-cli/internal/audit"
)

func cred(id, scope string, risk audit.RiskLevel) audit.AuditedCredential {
	return audit.AuditedCredential{ID: id, Name: id, Type: "deploy_key", Scope: scope, Risk: risk, CreatedAt: time.Now()}
}

func snap(creds ...audit.AuditedCredential) *audit.CredentialAudit {
	return &audit.CredentialAudit{Credentials: creds}
}

func TestDetectsNewCredential(t *testing.T) {
	d := Compare(snap(cred("a", "contents:read", audit.RiskLow)), snap(cred("a", "contents:read", audit.RiskLow), cred("b", "contents:write", audit.RiskHigh)))
	if len(d.Added) != 1 || d.Added[0].ID != "b" {
		t.Errorf("expected b as added, got %+v", d.Added)
	}
}

func TestDetectsRemovedCredential(t *testing.T) {
	d := Compare(snap(cred("a", "contents:read", audit.RiskLow), cred("b", "", audit.RiskLow)), snap(cred("a", "contents:read", audit.RiskLow)))
	if len(d.Removed) != 1 || d.Removed[0].ID != "b" {
		t.Errorf("expected b as removed, got %+v", d.Removed)
	}
}

func TestDetectsPrivilegeExpansion(t *testing.T) {
	d := Compare(snap(cred("a", "contents:read", audit.RiskLow)), snap(cred("a", "contents:write", audit.RiskHigh)))
	if len(d.ScopeExpanded) != 1 {
		t.Fatalf("expected 1 scope expansion, got %+v", d.ScopeExpanded)
	}
	if d.ScopeExpanded[0].Before != "contents:read" || d.ScopeExpanded[0].After != "contents:write" {
		t.Errorf("wrong scope change: %+v", d.ScopeExpanded[0])
	}
}

func TestReadToWriteIsExpansionWriteToReadIsReduction(t *testing.T) {
	d := Compare(snap(cred("a", "contents:write", audit.RiskHigh)), snap(cred("a", "contents:read", audit.RiskLow)))
	if len(d.ScopeExpanded) != 0 {
		t.Errorf("write->read must not be an expansion")
	}
	if len(d.ScopeReduced) != 1 {
		t.Errorf("write->read should be a reduction")
	}
}

func TestDetectsRiskIncrease(t *testing.T) {
	d := Compare(snap(cred("a", "", audit.RiskLow)), snap(cred("a", "", audit.RiskCritical)))
	if len(d.RiskIncreased) != 1 {
		t.Errorf("expected risk increase, got %+v", d.RiskIncreased)
	}
}

func TestNoDriftWhenIdentical(t *testing.T) {
	s := snap(cred("a", "contents:read", audit.RiskLow))
	d := Compare(s, s)
	if len(d.Added)+len(d.Removed)+len(d.ScopeExpanded)+len(d.ScopeReduced)+len(d.RiskIncreased)+len(d.RiskDecreased) != 0 {
		t.Errorf("identical snapshots must produce empty diff, got %+v", d)
	}
}

func TestEmptyAndSummary(t *testing.T) {
	d := &Diff{}
	if !d.Empty() {
		t.Errorf("zero diff must be empty")
	}
	d2 := Compare(
		snap(cred("a", "contents:read", audit.RiskLow)),
		snap(cred("a", "contents:write", audit.RiskHigh), cred("b", "", audit.RiskLow)),
	)
	if d2.Empty() {
		t.Errorf("diff with changes must not be empty")
	}
	s := d2.Summary()
	for _, want := range []string{"New credentials:", "Privilege expansions", "contents:read -> contents:write", "Risk increases"} {
		if !strings.Contains(s, want) {
			t.Errorf("summary missing %q", want)
		}
	}
}

func TestScopeExpandsEdges(t *testing.T) {
	cases := []struct {
		before, after string
		expands       bool
	}{
		{"contents:read", "contents:write", true},
		{"contents:write", "contents:read", false},
		{"read-only", "admin:write, contents:write", true},
		{"contents:read", "contents:read", false},
		{"contents:write", "contents:write, secrets:write", true},
		{"contents:write, secrets:write", "contents:write", false},
		{"", "contents:read", true},
	}
	for _, tc := range cases {
		if got := scopeExpands(tc.before, tc.after); got != tc.expands {
			t.Errorf("scopeExpands(%q, %q) = %v, want %v", tc.before, tc.after, got, tc.expands)
		}
	}
}
