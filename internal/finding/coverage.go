package finding

// ScanCoverage records how much of the scan target was actually analyzed.
// A scan that could not parse files is not a clean scan; consumers must be
// able to tell the difference between "no findings" and "could not look".
type ScanCoverage struct {
	Discovered int         `json:"discovered"`
	Analyzed   int         `json:"analyzed"`
	Failed     int         `json:"failed"`
	Issues     []ScanIssue `json:"issues,omitempty"`
}

type ScanIssue struct {
	Scope   string `json:"scope"`
	Message string `json:"message"`
}

// Complete reports whether everything discovered was analyzed.
func (c ScanCoverage) Complete() bool {
	return c.Failed == 0
}

// Status returns a human-readable coverage classification.
func (c ScanCoverage) Status() string {
	if c.Failed == 0 {
		return "complete"
	}
	if c.Analyzed == 0 {
		return "failed"
	}
	return "partial"
}

func (c *ScanCoverage) RecordSuccess() {
	c.Discovered++
	c.Analyzed++
}

func (c *ScanCoverage) RecordFailure(scope, message string) {
	c.Discovered++
	c.Failed++
	c.Issues = append(c.Issues, ScanIssue{Scope: scope, Message: message})
}
