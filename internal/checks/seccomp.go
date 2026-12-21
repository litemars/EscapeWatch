package checks

import (
	"strings"

	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

// SeccompCheck reports the seccomp enforcement state for the current process by
// reading the Seccomp field of /proc/self/status. Local read only.
type SeccompCheck struct{}

func (SeccompCheck) ID() string                     { return "EW-PRIV-004" }
func (SeccompCheck) Name() string                   { return "seccomp-profile" }
func (SeccompCheck) Category() findings.Category    { return findings.CatPrivileges }
func (SeccompCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c SeccompCheck) Evaluate(ctx Context) []findings.Finding {
	status, ok := ctx.Src.ReadFile("/proc/self/status")
	if !ok {
		return nil
	}
	switch seccompMode(status) {
	case 0:
		return []findings.Finding{{
			ID:           "EW-PRIV-004",
			Title:        "Seccomp disabled",
			Severity:     findings.SevHigh,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatPrivileges,
			Evidence:     "Seccomp mode: 0 (disabled)",
			WhyItMatters: "Without seccomp filtering, the container can invoke any syscall, greatly increasing the kernel attack surface.",
			Remediation:  "Use the default container-runtime seccomp profile or apply a custom profile.",
			References:   []string{"https://docs.docker.com/engine/security/seccomp/"},
		}}
	case 1:
		// Strict mode allows only read/write/exit/sigreturn: a control is present.
		return []findings.Finding{{
			ID:           "EW-PRIV-005",
			Title:        "Seccomp in strict mode",
			Severity:     findings.SevInfo, // -> control-present
			Confidence:   findings.ConfHigh,
			Category:     findings.CatPrivileges,
			Evidence:     "Seccomp mode: 1 (strict)",
			WhyItMatters: "Strict seccomp allows only read/write/exit/sigreturn.",
			Remediation:  "No action needed — this is a very restricted profile.",
		}}
	}
	// mode 2 (filter) is the typical default and is not reported; mode -1 means
	// the field was absent (inconclusive) and is left to the runner's evidence
	// gating.
	return nil
}

// seccompMode parses the Seccomp field; returns -1 when the field is absent.
func seccompMode(status string) int {
	for _, line := range strings.Split(status, "\n") {
		if strings.HasPrefix(line, "Seccomp:") {
			switch strings.TrimSpace(strings.TrimPrefix(line, "Seccomp:")) {
			case "0":
				return 0
			case "1":
				return 1
			case "2":
				return 2
			}
		}
	}
	return -1
}
