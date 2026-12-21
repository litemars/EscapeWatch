// Package findings defines the read-only finding contract: evidence states,
// severity, confidence, categories, and scoring. It mirrors the Python
// reference (src/escapewatch/models.py) so the two implementations can be
// compared on the same evidence during migration.
//
// Severity, confidence, and state are deliberately independent. A version or
// permission match is never promoted to a verified escape; it stays a
// potential exposure. See docs/evidence-model.md.
package findings

// Severity is the consequence if an observed weakness is relevant in context.
type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevInfo     Severity = "info"
)

// Weight is the base score contribution of a severity.
func (s Severity) Weight() int {
	switch s {
	case SevCritical:
		return 40
	case SevHigh:
		return 20
	case SevMedium:
		return 10
	case SevLow:
		return 3
	default:
		return 0
	}
}

// Rank orders severities from most to least severe (0 = critical).
func (s Severity) Rank() int {
	switch s {
	case SevCritical:
		return 0
	case SevHigh:
		return 1
	case SevMedium:
		return 2
	case SevLow:
		return 3
	default:
		return 4
	}
}

// Confidence is the quality of the evidence, independent of severity.
type Confidence string

const (
	ConfHigh   Confidence = "high"
	ConfMedium Confidence = "medium"
	ConfLow    Confidence = "low"
)

// Multiplier scales the severity weight by evidence quality.
func (c Confidence) Multiplier() float64 {
	switch c {
	case ConfHigh:
		return 1.0
	case ConfMedium:
		return 0.7
	case ConfLow:
		return 0.4
	default:
		return 0.0
	}
}

// State is the read-only evidence verdict for a finding.
type State string

const (
	StateControlPresent    State = "control-present"
	StateControlWeakness   State = "control-weakness"
	StatePotentialExposure State = "potential-exposure"
	StateInconclusive      State = "inconclusive"
	StateNotApplicable     State = "not-applicable"
)

// Category groups checks and maps 1:1 to the finding-id prefix.
type Category string

const (
	CatPrivileges Category = "runtime-privileges"
	CatFilesystem Category = "filesystem-mounts"
	CatNamespaces Category = "namespaces"
	CatKubernetes Category = "kubernetes"
	CatCloud      Category = "cloud-metadata"
	CatSockets    Category = "runtime-sockets"
	CatSecrets    Category = "secrets-exposure"
	CatRuntime    Category = "runtime-versions"
	CatKernel     Category = "kernel-vulns"
	CatChain      Category = "attack-chains"
)

// Finding is a single read-only assessment result.
type Finding struct {
	ID            string
	Title         string
	Severity      Severity
	Confidence    Confidence
	Category      Category
	State         State // empty means "derive" via EffectiveState
	Evidence      string
	WhyItMatters  string
	Remediation   string
	References    []string
	Prerequisites []string
	BlockedBy     []string
	// ScoreExcludedReason zeroes the finding's score when a composite finding
	// already accounts for it (correlation deduplication).
	ScoreExcludedReason string
}

// WeightedScore is severity weight x confidence multiplier, or 0 when excluded.
func (f Finding) WeightedScore() float64 {
	if f.ScoreExcludedReason != "" {
		return 0
	}
	return float64(f.Severity.Weight()) * f.Confidence.Multiplier()
}

// EffectiveState returns an explicit State, or a conservative default so weak
// version/advisory evidence is never presented as a confirmed weakness.
// This matches Finding.effective_state in the Python reference.
func (f Finding) EffectiveState() State {
	if f.State != "" {
		return f.State
	}
	if f.Severity == SevInfo {
		return StateControlPresent
	}
	if f.Category == CatRuntime || f.Category == CatKernel {
		return StatePotentialExposure
	}
	if f.Confidence == ConfLow {
		return StatePotentialExposure
	}
	return StateControlWeakness
}
