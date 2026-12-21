package output

import (
	"encoding/json"

	"github.com/litemars/escapewatch/internal/evaluation"
	"github.com/litemars/escapewatch/internal/findings"
	"github.com/litemars/escapewatch/internal/meta"
)

const (
	sarifVersion = "2.1.0"
	sarifSchema  = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)

// sarifLevels orders SARIF levels from most to least severe, for rule merging.
var sarifLevels = []string{"error", "warning", "note", "none"}

func sarifLevel(s findings.Severity) string {
	switch s {
	case findings.SevCritical, findings.SevHigh:
		return "error"
	case findings.SevMedium:
		return "warning"
	default:
		return "note"
	}
}

func levelRank(level string) int {
	for i, l := range sarifLevels {
		if l == level {
			return i
		}
	}
	return len(sarifLevels)
}

// SARIF renders the result as SARIF v2.1.0. The finding contract is carried in
// result/rule properties (including the read-only `state`); there is no
// exploit/verification data.
func SARIF(res evaluation.Result) (string, error) {
	rep := buildReport(res) // reuse environment and check-error serialization

	ruleOrder := []string{}
	ruleByID := map[string]map[string]any{}
	results := []map[string]any{}

	for _, f := range res.Findings {
		level := sarifLevel(f.Severity)
		if existing, seen := ruleByID[f.ID]; !seen {
			rule := map[string]any{
				"id":               f.ID,
				"name":             f.Title,
				"shortDescription": map[string]any{"text": f.Title},
				"fullDescription":  map[string]any{"text": f.WhyItMatters},
				"helpUri":          firstRef(f.References),
				"help": map[string]any{
					"text":     f.Remediation,
					"markdown": "**Remediation:** " + f.Remediation,
				},
				"defaultConfiguration": map[string]any{"level": level},
				"properties": map[string]any{
					"tags":       []string{string(f.Category)},
					"severity":   string(f.Severity),
					"confidence": string(f.Confidence),
				},
			}
			ruleByID[f.ID] = rule
			ruleOrder = append(ruleOrder, f.ID)
		} else {
			mergeRule(existing, f, level)
		}

		results = append(results, map[string]any{
			"ruleId": f.ID,
			"level":  level,
			"message": map[string]any{
				"text": f.Title + ": " + f.Evidence,
			},
			"properties": map[string]any{
				"title":         f.Title,
				"severity":      string(f.Severity),
				"confidence":    string(f.Confidence),
				"category":      string(f.Category),
				"weightedScore": f.WeightedScore(),
				"remediation":   f.Remediation,
				"state":         string(f.EffectiveState()),
				"prerequisites": strOrEmpty(f.Prerequisites),
				"blockedBy":     strOrEmpty(f.BlockedBy),
			},
		})
	}

	rules := make([]map[string]any, 0, len(ruleOrder))
	for _, id := range ruleOrder {
		rules = append(rules, ruleByID[id])
	}

	sarif := map[string]any{
		"$schema": sarifSchema,
		"version": sarifVersion,
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "escapewatch",
						"version":        meta.Version,
						"informationUri": "https://github.com/litemars/escapewatch",
						"rules":          rules,
					},
				},
				"results": results,
				"invocations": []map[string]any{
					{
						"executionSuccessful": len(res.CheckErrors) == 0,
						"properties": map[string]any{
							"environment": rep.Environment,
							"summary": map[string]any{
								"schemaVersion":  meta.SchemaVersion,
								"totalScore":     res.TotalScore(),
								"grade":          res.Grade(),
								"findingCount":   len(res.Findings),
								"checksExecuted": res.CheckCount,
								"checksFailed":   len(res.CheckErrors),
								"findingStates":  res.FindingStateCounts(),
							},
							"checkErrors": rep.CheckErrors,
						},
					},
				},
			},
		},
	}

	b, err := json.MarshalIndent(sarif, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func mergeRule(rule map[string]any, f findings.Finding, newLevel string) {
	cfg := rule["defaultConfiguration"].(map[string]any)
	oldLevel, _ := cfg["level"].(string)
	props := rule["properties"].(map[string]any)
	if levelRank(newLevel) < levelRank(oldLevel) {
		cfg["level"] = newLevel
		props["severity"] = string(f.Severity)
	}
	full := rule["fullDescription"].(map[string]any)
	if oldText, _ := full["text"].(string); len(f.WhyItMatters) > len(oldText) {
		full["text"] = f.WhyItMatters
	}
	tags := props["tags"].([]string)
	cat := string(f.Category)
	found := false
	for _, t := range tags {
		if t == cat {
			found = true
			break
		}
	}
	if !found {
		props["tags"] = append(tags, cat)
	}
}

func firstRef(refs []string) string {
	if len(refs) > 0 {
		return refs[0]
	}
	return ""
}
