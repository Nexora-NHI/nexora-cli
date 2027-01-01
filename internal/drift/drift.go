// Package drift compares two credential audit snapshots and reports what
// changed: new or removed credentials, privilege expansion or reduction,
// and risk movement. This is the point of taking snapshots at all.
package drift

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Nexora-NHI/nexora-cli/internal/audit"
)

// Diff is the result of comparing a baseline snapshot to a current one.
type Diff struct {
	Added         []audit.AuditedCredential `json:"added,omitempty"`
	Removed       []audit.AuditedCredential `json:"removed,omitempty"`
	ScopeExpanded []ScopeChange             `json:"scope_expanded,omitempty"`
	ScopeReduced  []ScopeChange             `json:"scope_reduced,omitempty"`
	RiskIncreased []RiskChange              `json:"risk_increased,omitempty"`
	RiskDecreased []RiskChange              `json:"risk_decreased,omitempty"`
}

// ScopeChange records a permission change on a credential present in both snapshots.
type ScopeChange struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// RiskChange records a risk-level movement on a credential present in both snapshots.
type RiskChange struct {
	ID     string          `json:"id"`
	Name   string          `json:"name"`
	Before audit.RiskLevel `json:"before"`
	After  audit.RiskLevel `json:"after"`
}

// Empty reports whether the diff contains no changes.
func (d *Diff) Empty() bool {
	return len(d.Added) == 0 && len(d.Removed) == 0 &&
		len(d.ScopeExpanded) == 0 && len(d.ScopeReduced) == 0 &&
		len(d.RiskIncreased) == 0 && len(d.RiskDecreased) == 0
}

// Compare diffs baseline against current. Matching is by credential ID.
func Compare(baseline, current *audit.CredentialAudit) *Diff {
	d := &Diff{}

	before := indexByID(baseline.Credentials)
	after := indexByID(current.Credentials)

	for id, cur := range after {
		prev, ok := before[id]
		if !ok {
			d.Added = append(d.Added, cur)
			continue
		}

		if cur.Scope != prev.Scope {
			change := ScopeChange{ID: id, Name: cur.Name, Before: prev.Scope, After: cur.Scope}
			if scopeExpands(prev.Scope, cur.Scope) {
				d.ScopeExpanded = append(d.ScopeExpanded, change)
			} else {
				d.ScopeReduced = append(d.ScopeReduced, change)
			}
		}

		if cur.Risk != prev.Risk {
			change := RiskChange{ID: id, Name: cur.Name, Before: prev.Risk, After: cur.Risk}
			if riskRank(cur.Risk) < riskRank(prev.Risk) {
				d.RiskIncreased = append(d.RiskIncreased, change)
			} else {
				d.RiskDecreased = append(d.RiskDecreased, change)
			}
		}
	}

	for id, prev := range before {
		if _, ok := after[id]; !ok {
			d.Removed = append(d.Removed, prev)
		}
	}

	sort.Slice(d.Added, func(i, j int) bool { return d.Added[i].ID < d.Added[j].ID })
	sort.Slice(d.Removed, func(i, j int) bool { return d.Removed[i].ID < d.Removed[j].ID })
	sort.Slice(d.ScopeExpanded, func(i, j int) bool { return d.ScopeExpanded[i].ID < d.ScopeExpanded[j].ID })
	sort.Slice(d.ScopeReduced, func(i, j int) bool { return d.ScopeReduced[i].ID < d.ScopeReduced[j].ID })

	return d
}

func indexByID(creds []audit.AuditedCredential) map[string]audit.AuditedCredential {
	m := make(map[string]audit.AuditedCredential, len(creds))
	for _, c := range creds {
		m[c.ID] = c
	}
	return m
}

// scopeExpands reports whether moving from before to after grants more access.
// The audit only records coarse scopes ("contents:write", visibility strings,
// app permission summaries), so the comparison is textual: any write scope
// replacing a read scope, or a scope gaining entries, counts as expansion.
func scopeExpands(before, after string) bool {
	beforeWrite := strings.Contains(before, "write")
	afterWrite := strings.Contains(after, "write")

	// Losing write access is never an expansion, whatever else changed.
	if beforeWrite && !afterWrite {
		return false
	}
	// Gaining write access always is.
	if afterWrite && !beforeWrite {
		return true
	}

	// Same write posture: expansion means new permission entries appeared.
	beforePerms := splitPerms(before)
	afterPerms := splitPerms(after)
	for p := range afterPerms {
		if !beforePerms[p] {
			return true
		}
	}
	return false
}

func splitPerms(scope string) map[string]bool {
	out := map[string]bool{}
	for _, p := range strings.Split(scope, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out[p] = true
		}
	}
	return out
}

func riskRank(r audit.RiskLevel) int {
	switch r {
	case audit.RiskCritical:
		return 0
	case audit.RiskHigh:
		return 1
	case audit.RiskMedium:
		return 2
	case audit.RiskLow:
		return 3
	}
	return 4
}

// Summary renders the diff as human-readable terminal output.
func (d *Diff) Summary() string {
	var b strings.Builder

	fmt.Fprintf(&b, "New credentials:              %d\n", len(d.Added))
	fmt.Fprintf(&b, "Removed credentials:          %d\n", len(d.Removed))
	fmt.Fprintf(&b, "Privilege expansions:         %d\n", len(d.ScopeExpanded))
	fmt.Fprintf(&b, "Privilege reductions:         %d\n", len(d.ScopeReduced))
	fmt.Fprintf(&b, "Risk increases:               %d\n", len(d.RiskIncreased))
	fmt.Fprintf(&b, "Risk decreases:               %d\n", len(d.RiskDecreased))

	if len(d.ScopeExpanded) > 0 {
		b.WriteString("\nPrivilege expansions (review first):\n")
		for _, sc := range d.ScopeExpanded {
			fmt.Fprintf(&b, "  %s: %s -> %s\n", sc.Name, sc.Before, sc.After)
		}
	}

	if len(d.Added) > 0 {
		b.WriteString("\nNew credentials:\n")
		for _, c := range d.Added {
			fmt.Fprintf(&b, "  %s [%s] scope=%s\n", c.Name, strings.ToUpper(string(c.Risk)), c.Scope)
		}
	}

	if len(d.RiskIncreased) > 0 {
		b.WriteString("\nRisk increases:\n")
		for _, rc := range d.RiskIncreased {
			fmt.Fprintf(&b, "  %s: %s -> %s\n", rc.Name, rc.Before, rc.After)
		}
	}

	return b.String()
}
