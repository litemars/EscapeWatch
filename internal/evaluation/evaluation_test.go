package evaluation

import (
	"testing"

	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

func sampleResult() Result {
	return Result{
		Findings: []findings.Finding{
			{ID: "EW-FS-001", Severity: findings.SevCritical, Confidence: findings.ConfHigh, Category: findings.CatFilesystem},
			{ID: "EW-RT-003", Severity: findings.SevHigh, Confidence: findings.ConfMedium, Category: findings.CatRuntime},
			{ID: "EW-K8S-003", Severity: findings.SevInfo, Confidence: findings.ConfHigh, Category: findings.CatKubernetes},
		},
		CheckCount: 3,
	}
}

func TestTotalScoreAndGrade(t *testing.T) {
	r := sampleResult()
	if got := r.TotalScore(); got != 54 { // 40 + 14 + 0
		t.Fatalf("TotalScore = %v, want 54", got)
	}
	if got := r.Grade(); got != "D" { // 50-99 -> D
		t.Fatalf("Grade = %q, want D", got)
	}
}

func TestGradeUndeterminedOnCheckError(t *testing.T) {
	r := sampleResult()
	r.CheckErrors = append(r.CheckErrors, CheckError{Check: "x", Category: "y", Error: "boom"})
	if got := r.Grade(); got != "U" {
		t.Fatalf("Grade with check error = %q, want U", got)
	}
}

func TestFindingStateCounts(t *testing.T) {
	counts := sampleResult().FindingStateCounts()
	if counts["control-weakness"] != 1 || counts["potential-exposure"] != 1 || counts["control-present"] != 1 {
		t.Fatalf("unexpected state counts: %v", counts)
	}
}

func TestMaxSeverity(t *testing.T) {
	sev, ok := sampleResult().MaxSeverity()
	if !ok || sev != findings.SevCritical {
		t.Fatalf("MaxSeverity = %v, %v; want critical, true", sev, ok)
	}
	if _, ok := (Result{}).MaxSeverity(); ok {
		t.Fatal("MaxSeverity on empty result should report false")
	}
}

// TestRunReportsIncompleteWithoutEvidence proves missing visibility cannot
// become a pass: with no readable /proc evidence (or a non-Linux platform),
// the run is incomplete and graded U.
func TestRunReportsIncompleteWithoutEvidence(t *testing.T) {
	res := Run(evidence.MapSource{}, Options{})
	if len(res.CheckErrors) == 0 {
		t.Fatal("expected at least one check error when required evidence is absent")
	}
	if res.Grade() != "U" {
		t.Fatalf("Grade = %q, want U", res.Grade())
	}
}
