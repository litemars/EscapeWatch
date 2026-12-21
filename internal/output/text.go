package output

import (
	"fmt"
	"strings"

	"github.com/litemars/escapewatch/internal/evaluation"
	"github.com/litemars/escapewatch/internal/findings"
)

func severityIcon(s findings.Severity) string {
	switch s {
	case findings.SevCritical:
		return "[!!]"
	case findings.SevHigh:
		return "[!] "
	case findings.SevMedium:
		return "[~] "
	case findings.SevLow:
		return "[.] "
	default:
		return "[i] "
	}
}

// Text renders the result as a deterministic plain-text report. Findings are
// already ordered by the evaluator.
func Text(res evaluation.Result, compact bool) string {
	var b strings.Builder
	w := func(s string) { b.WriteString(s); b.WriteByte('\n') }

	w("")
	w(strings.Repeat("=", 70))
	w("  EscapeWatch — Container-to-host isolation assessment")
	w(strings.Repeat("=", 70))
	w("")

	env := res.Env
	w(fmt.Sprintf("  Context:      %s", env.Summary()))
	w(fmt.Sprintf("  Kernel:       %s", env.KernelVersion))
	w(fmt.Sprintf("  Hostname:     %s", env.Hostname))
	cg := env.CgroupVersion
	if cg == "" {
		cg = "unknown"
	}
	w(fmt.Sprintf("  cgroup:       %s", cg))
	initProc := env.InitProcess
	if initProc == "" {
		initProc = "unknown"
	}
	w(fmt.Sprintf("  Init:         %s", initProc))
	w("")

	w(fmt.Sprintf("  Risk Score: %.0f  Grade: %s  Findings: %d",
		res.TotalScore(), res.Grade(), len(res.Findings)))
	if len(res.CheckErrors) > 0 {
		w(fmt.Sprintf("  Checks failed: %d", len(res.CheckErrors)))
	}
	w("")

	if len(res.Findings) == 0 {
		if len(res.CheckErrors) > 0 {
			w("  Assessment incomplete; no isolation verdict was produced.")
		} else {
			w("  No isolation-risk findings detected.")
		}
		w("")
		return b.String()
	}

	w(strings.Repeat("-", 70))
	for _, f := range res.Findings {
		w(fmt.Sprintf("  %s %s — %s", severityIcon(f.Severity), f.ID, f.Title))
		w(fmt.Sprintf("     State: %s  Severity: %s  Confidence: %s  Score: %.0f",
			f.EffectiveState(), f.Severity, f.Confidence, f.WeightedScore()))
		w(fmt.Sprintf("     Evidence: %s", f.Evidence))
		if f.ScoreExcludedReason != "" {
			w(fmt.Sprintf("     Scoring: excluded (%s)", f.ScoreExcludedReason))
		}
		if !compact {
			w(fmt.Sprintf("     Impact: %s", f.WhyItMatters))
			w(fmt.Sprintf("     Fix: %s", f.Remediation))
			if len(f.References) > 0 {
				w(fmt.Sprintf("     Ref: %s", f.References[0]))
			}
		}
		w("")
	}
	return b.String()
}
