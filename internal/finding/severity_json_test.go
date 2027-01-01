package finding

import (
	"encoding/json"
	"testing"
)

func TestSeverityMarshalsAsString(t *testing.T) {
	f := Finding{Severity: SeverityHigh, RuleID: "X"}
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]interface{}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["severity"] != "HIGH" {
		t.Errorf("severity should serialize as string HIGH, got %v", decoded["severity"])
	}
}

func TestSeverityRoundTrip(t *testing.T) {
	for _, s := range []Severity{SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical} {
		data, _ := json.Marshal(s)
		var back Severity
		if err := json.Unmarshal(data, &back); err != nil {
			t.Fatalf("unmarshal %v: %v", s, err)
		}
		if back != s {
			t.Errorf("round trip failed: %v -> %v", s, back)
		}
	}
}

func TestSeverityUnmarshalNumericCompat(t *testing.T) {
	// Old JSON output had integers; reading old files must still work.
	var s Severity
	if err := json.Unmarshal([]byte("3"), &s); err != nil {
		t.Fatalf("numeric compat broken: %v", err)
	}
	if s != SeverityHigh {
		t.Errorf("numeric 3 should decode to SeverityHigh, got %v", s)
	}
}
