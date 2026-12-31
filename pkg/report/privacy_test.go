package report

import (
	"github.com/ConstantineCTF/hardend/pkg/checks"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHTMLUntrustedEvidenceAndPrivateReport(t *testing.T) {
	attack := `<script>alert("fixture")</script>`
	r := &checks.Results{SystemInfo: checks.SystemInfo{Hostname: attack, OS: attack, Kernel: attack}, Duration: attack}
	r.AddFinding(&checks.Finding{Status: checks.StatusFail, Severity: checks.SeverityHigh, Category: attack, Title: attack, Description: attack, Actual: attack, Expected: attack, Remediation: attack})
	path := filepath.Join(t.TempDir(), "report.html")
	if err := os.WriteFile(path, []byte("previous"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := NewReporter("html", false).Generate(r, path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), attack) || !strings.Contains(string(data), "&lt;script&gt;") {
		t.Fatal("untrusted HTML is executable")
	}
	if r.SystemInfo.Hostname != attack || r.Findings[0].Actual != attack {
		t.Fatal("render mutated raw evidence")
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal("report permissions are not private")
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := NewReporter("json", false).Generate(r, link); err == nil {
		t.Fatal("symlink output accepted")
	}
}

func TestSkippedHTMLDoesNotImplyAssessedSecurity(t *testing.T) {
	r := &checks.Results{}
	r.AddFinding(&checks.Finding{Status: checks.StatusSkip, Severity: checks.SeverityCritical})
	if !strings.Contains(NewReporter("html", false).generateHTMLReport(r), "UNKNOWN") {
		t.Fatal("unassessed HTML summary lost UNKNOWN")
	}
}
