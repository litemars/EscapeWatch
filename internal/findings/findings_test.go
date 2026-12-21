package findings

import "testing"

func TestEffectiveStateDerivation(t *testing.T) {
	cases := []struct {
		name string
		f    Finding
		want State
	}{
		{"info is control-present", Finding{Severity: SevInfo, Confidence: ConfHigh, Category: CatCloud}, StateControlPresent},
		{"runtime version is potential-exposure", Finding{Severity: SevHigh, Confidence: ConfMedium, Category: CatRuntime}, StatePotentialExposure},
		{"kernel is potential-exposure", Finding{Severity: SevCritical, Confidence: ConfHigh, Category: CatKernel}, StatePotentialExposure},
		{"low confidence is potential-exposure", Finding{Severity: SevLow, Confidence: ConfLow, Category: CatKubernetes}, StatePotentialExposure},
		{"observed weakness is control-weakness", Finding{Severity: SevCritical, Confidence: ConfHigh, Category: CatFilesystem}, StateControlWeakness},
		{"explicit state wins", Finding{Severity: SevCritical, Confidence: ConfHigh, Category: CatFilesystem, State: StateInconclusive}, StateInconclusive},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.f.EffectiveState(); got != c.want {
				t.Fatalf("EffectiveState() = %q, want %q", got, c.want)
			}
		})
	}
}

func TestWeightedScore(t *testing.T) {
	cases := []struct {
		f    Finding
		want float64
	}{
		{Finding{Severity: SevCritical, Confidence: ConfHigh}, 40},
		{Finding{Severity: SevHigh, Confidence: ConfMedium}, 14},
		{Finding{Severity: SevMedium, Confidence: ConfLow}, 4},
		{Finding{Severity: SevInfo, Confidence: ConfHigh}, 0},
		{Finding{Severity: SevCritical, Confidence: ConfHigh, ScoreExcludedReason: "superseded"}, 0},
	}
	for _, c := range cases {
		if got := c.f.WeightedScore(); got != c.want {
			t.Fatalf("WeightedScore(sev=%s conf=%s excl=%q) = %v, want %v",
				c.f.Severity, c.f.Confidence, c.f.ScoreExcludedReason, got, c.want)
		}
	}
}

func TestSeverityRankOrdering(t *testing.T) {
	if SevCritical.Rank() >= SevHigh.Rank() || SevHigh.Rank() >= SevMedium.Rank() ||
		SevMedium.Rank() >= SevLow.Rank() || SevLow.Rank() >= SevInfo.Rank() {
		t.Fatal("severity ranks are not strictly increasing from critical to info")
	}
}
