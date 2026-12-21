package output

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/litemars/escapewatch/internal/evaluation"
	"github.com/litemars/escapewatch/internal/findings"
)

func TestJSONShapeAndSchemaVersion(t *testing.T) {
	res := evaluation.Result{
		Findings: []findings.Finding{
			{
				ID: "EW-FS-001", Title: "Container runtime socket mounted",
				Severity: findings.SevCritical, Confidence: findings.ConfHigh,
				Category: findings.CatFilesystem, Evidence: "Socket found: /var/run/docker.sock",
				WhyItMatters: "x", Remediation: "y",
			},
		},
		CheckCount: 3,
	}

	raw, err := JSON(res)
	if err != nil {
		t.Fatalf("JSON() error: %v", err)
	}
	if strings.Contains(raw, "verification") {
		t.Fatal("output must not contain a 'verification' field (exploit machinery removed)")
	}

	var got map[string]any
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if got["schema_version"] != "1.0.0" {
		t.Fatalf("schema_version = %v, want 1.0.0", got["schema_version"])
	}
	summary := got["summary"].(map[string]any)
	if summary["grade"] != "C" { // single critical/high finding = 40 -> C (20-49)
		t.Fatalf("grade = %v, want C", summary["grade"])
	}
	states := summary["finding_states"].(map[string]any)
	if states["control-weakness"].(float64) != 1 {
		t.Fatalf("finding_states = %v", states)
	}
	f0 := got["findings"].([]any)[0].(map[string]any)
	if f0["state"] != "control-weakness" {
		t.Fatalf("finding state = %v, want control-weakness", f0["state"])
	}
	// References/prerequisites/blocked_by must serialize as [] not null.
	if _, ok := f0["references"].([]any); !ok {
		t.Fatalf("references should be a JSON array, got %T", f0["references"])
	}
}
