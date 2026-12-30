package checks

import "testing"

func TestSummarySeparatesIssuesFromUnevaluatedAndPassedChecks(t *testing.T) {
	r := &Results{}
	for _, s := range []CheckStatus{StatusPass, StatusSkip, StatusInfo} {
		r.AddFinding(&Finding{Status: s, Severity: SeverityCritical})
	}
	if r.Summary.CriticalIssues != 0 || r.HasCriticalVulnerabilities() {
		t.Fatal("non-failures inflated issue statistics")
	}
	r.AddFinding(&Finding{Status: StatusFail, Severity: SeverityHigh})
	if r.Summary.HighIssues != 1 || r.GenerateSecurityScore() != 50 {
		t.Fatal("score includes unevaluated findings")
	}
	r = &Results{}
	r.AddFinding(&Finding{Status: StatusSkip, Severity: SeverityCritical})
	if r.GetThreatLevel() != "UNKNOWN" || r.GenerateSecurityScore() != 0 {
		t.Fatal("unassessed report implies security")
	}
}
