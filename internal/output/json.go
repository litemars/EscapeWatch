// Package output renders an evaluation.Result into the supported formats. The
// JSON shape matches the Python reference and schemas/report.schema.json and is
// versioned by schema_version.
package output

import (
	"encoding/json"

	"github.com/litemars/escapewatch/internal/evaluation"
	"github.com/litemars/escapewatch/internal/meta"
)

type jsonReport struct {
	Version       string           `json:"version"`
	SchemaVersion string           `json:"schema_version"`
	Environment   jsonEnv          `json:"environment"`
	Summary       jsonSummary      `json:"summary"`
	Findings      []jsonFinding    `json:"findings"`
	CheckErrors   []jsonCheckError `json:"check_errors"`
}

type jsonEnv struct {
	IsContainer       bool              `json:"is_container"`
	IsDocker          bool              `json:"is_docker"`
	IsKubernetes      bool              `json:"is_kubernetes"`
	IsContainerd      bool              `json:"is_containerd"`
	IsHost            bool              `json:"is_host"`
	IsRootless        bool              `json:"is_rootless"`
	AllowActiveProbes bool              `json:"allow_active_probes"`
	KernelVersion     string            `json:"kernel_version"`
	CgroupVersion     string            `json:"cgroup_version"`
	InitProcess       string            `json:"init_process"`
	Hostname          string            `json:"hostname"`
	ContainerID       string            `json:"container_id"`
	RuntimeHints      []string          `json:"runtime_hints"`
	NamespaceIDs      map[string]string `json:"namespace_ids"`
}

type jsonSummary struct {
	TotalScore         float64                 `json:"total_score"`
	Grade              string                  `json:"grade"`
	FindingCount       int                     `json:"finding_count"`
	MaxSeverity        *string                 `json:"max_severity"`
	ChecksExecuted     int                     `json:"checks_executed"`
	ChecksFailed       int                     `json:"checks_failed"`
	AssessmentComplete bool                    `json:"assessment_complete"`
	FindingStates      map[string]int          `json:"finding_states"`
	Categories         map[string]jsonCatScore `json:"categories"`
}

type jsonCatScore struct {
	TotalScore   float64 `json:"total_score"`
	FindingCount int     `json:"finding_count"`
}

type jsonFinding struct {
	ID                  string   `json:"id"`
	Title               string   `json:"title"`
	Severity            string   `json:"severity"`
	Confidence          string   `json:"confidence"`
	State               string   `json:"state"`
	Category            string   `json:"category"`
	Evidence            string   `json:"evidence"`
	WhyItMatters        string   `json:"why_it_matters"`
	Remediation         string   `json:"remediation"`
	References          []string `json:"references"`
	Prerequisites       []string `json:"prerequisites"`
	BlockedBy           []string `json:"blocked_by"`
	ScoreExcludedReason *string  `json:"score_excluded_reason"`
	WeightedScore       float64  `json:"weighted_score"`
}

type jsonCheckError struct {
	Check    string `json:"check"`
	Category string `json:"category"`
	Error    string `json:"error"`
}

func strOrEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func buildReport(res evaluation.Result) jsonReport {
	env := res.Env
	rep := jsonReport{
		Version:       meta.Version,
		SchemaVersion: meta.SchemaVersion,
		Environment: jsonEnv{
			IsContainer:       env.IsContainer,
			IsDocker:          env.IsDocker,
			IsKubernetes:      env.IsKubernetes,
			IsContainerd:      env.IsContainerd,
			IsHost:            env.IsHost,
			IsRootless:        env.IsRootless,
			AllowActiveProbes: env.AllowActiveProbes,
			KernelVersion:     env.KernelVersion,
			CgroupVersion:     env.CgroupVersion,
			InitProcess:       env.InitProcess,
			Hostname:          env.Hostname,
			ContainerID:       env.ContainerID,
			RuntimeHints:      strOrEmpty(env.RuntimeHints),
			NamespaceIDs:      map[string]string{},
		},
		Findings:    []jsonFinding{},
		CheckErrors: []jsonCheckError{},
	}

	for _, f := range res.Findings {
		var excluded *string
		if f.ScoreExcludedReason != "" {
			r := f.ScoreExcludedReason
			excluded = &r
		}
		rep.Findings = append(rep.Findings, jsonFinding{
			ID:                  f.ID,
			Title:               f.Title,
			Severity:            string(f.Severity),
			Confidence:          string(f.Confidence),
			State:               string(f.EffectiveState()),
			Category:            string(f.Category),
			Evidence:            f.Evidence,
			WhyItMatters:        f.WhyItMatters,
			Remediation:         f.Remediation,
			References:          strOrEmpty(f.References),
			Prerequisites:       strOrEmpty(f.Prerequisites),
			BlockedBy:           strOrEmpty(f.BlockedBy),
			ScoreExcludedReason: excluded,
			WeightedScore:       f.WeightedScore(),
		})
	}

	for _, e := range res.CheckErrors {
		rep.CheckErrors = append(rep.CheckErrors, jsonCheckError{
			Check:    e.Check,
			Category: e.Category,
			Error:    e.Error,
		})
	}

	var maxSev *string
	if sev, ok := res.MaxSeverity(); ok {
		s := string(sev)
		maxSev = &s
	}
	cats := map[string]jsonCatScore{}
	for cat, cs := range res.CategoryScores() {
		cats[string(cat)] = jsonCatScore{TotalScore: cs.TotalScore, FindingCount: cs.FindingCount}
	}
	rep.Summary = jsonSummary{
		TotalScore:         res.TotalScore(),
		Grade:              res.Grade(),
		FindingCount:       len(res.Findings),
		MaxSeverity:        maxSev,
		ChecksExecuted:     res.CheckCount,
		ChecksFailed:       len(res.CheckErrors),
		AssessmentComplete: len(res.CheckErrors) == 0,
		FindingStates:      res.FindingStateCounts(),
		Categories:         cats,
	}
	return rep
}

// JSON renders the result as indented JSON.
func JSON(res evaluation.Result) (string, error) {
	b, err := json.MarshalIndent(buildReport(res), "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}
