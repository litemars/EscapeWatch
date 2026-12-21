// Package evaluation runs the read-only assessment pipeline: detect the
// environment, select applicable checks within the active mode, evaluate them
// without side effects, and aggregate findings, scores, and grade. It mirrors
// the Python reference runner (src/escapewatch/runner.py).
package evaluation

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"sort"

	"github.com/litemars/escapewatch/internal/checks"
	"github.com/litemars/escapewatch/internal/discovery"
	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
	"github.com/litemars/escapewatch/internal/kube"
)

// CheckError records a check that could not produce a trustworthy answer. Any
// check error forces grade U, so missing visibility never becomes a pass.
type CheckError struct {
	Check    string
	Category string
	Error    string
}

// Options controls a run.
type Options struct {
	// Categories restricts to these categories when non-empty.
	Categories []findings.Category
	// Active enables bounded, read-only network/API reads. Default is
	// local-only with no network calls.
	Active bool
}

// Result is a complete assessment result.
type Result struct {
	Env         discovery.Environment
	Findings    []findings.Finding
	CheckCount  int
	CheckErrors []CheckError
}

// TotalScore sums the weighted scores of all findings.
func (r Result) TotalScore() float64 {
	var t float64
	for _, f := range r.Findings {
		t += f.WeightedScore()
	}
	return t
}

// Grade is the letter grade, or U for an incomplete assessment.
func (r Result) Grade() string {
	if len(r.CheckErrors) > 0 {
		return "U"
	}
	switch s := r.TotalScore(); {
	case s == 0:
		return "A"
	case s < 20:
		return "B"
	case s < 50:
		return "C"
	case s < 100:
		return "D"
	default:
		return "F"
	}
}

// MaxSeverity returns the most severe finding's severity and true, or false if
// there are no findings.
func (r Result) MaxSeverity() (findings.Severity, bool) {
	best := findings.Severity("")
	found := false
	for _, f := range r.Findings {
		if !found || f.Severity.Rank() < best.Rank() {
			best, found = f.Severity, true
		}
	}
	return best, found
}

// FindingStateCounts counts findings by effective state.
func (r Result) FindingStateCounts() map[string]int {
	m := map[string]int{}
	for _, f := range r.Findings {
		m[string(f.EffectiveState())]++
	}
	return m
}

// CategoryScore aggregates one category.
type CategoryScore struct {
	TotalScore   float64
	FindingCount int
}

// CategoryScores aggregates findings by category.
func (r Result) CategoryScores() map[findings.Category]CategoryScore {
	m := map[findings.Category]CategoryScore{}
	for _, f := range r.Findings {
		cs := m[f.Category]
		cs.TotalScore += f.WeightedScore()
		cs.FindingCount++
		m[f.Category] = cs
	}
	return m
}

// Run executes the pipeline against the given Source.
func Run(src evidence.Source, opts Options) Result {
	env := discovery.Detect(src)
	env.AllowActiveProbes = opts.Active
	res := Result{Env: env}

	if runtime.GOOS != "linux" {
		res.CheckErrors = append(res.CheckErrors, CheckError{
			Check:    "environment",
			Category: "environment",
			Error:    fmt.Sprintf("Unsupported platform: %s; EscapeWatch requires Linux /proc and /sys", runtime.GOOS),
		})
		return res
	}
	for _, req := range []string{"/proc/self/status", "/proc/self/mountinfo", "/proc/self/uid_map"} {
		if !src.Exists(req) {
			res.CheckErrors = append(res.CheckErrors, CheckError{
				Check:    "visibility",
				Category: "environment",
				Error:    "Required kernel evidence is unavailable: " + req,
			})
		}
	}

	ctx := checks.Context{Env: env, Src: src}
	// The network prober and Kubernetes API client exist only in the active
	// mode. A local-only run leaves them nil, so no check can make a network or
	// API call by default.
	if opts.Active {
		ctx.Prober = evidence.OSProber{}
		if host := os.Getenv("KUBERNETES_SERVICE_HOST"); host != "" {
			port := os.Getenv("KUBERNETES_SERVICE_PORT")
			if port == "" {
				port = "443"
			}
			ctx.Kube = kube.NewRealClient(src, net.JoinHostPort(host, port))
		}
	}
	for _, c := range checks.Default() {
		// On a node, container-boundary checks do not apply; keep only
		// runtime/kernel categories, as the Python reference does.
		if env.IsHost && c.Category() != findings.CatRuntime && c.Category() != findings.CatKernel {
			continue
		}
		if len(opts.Categories) > 0 && !containsCategory(opts.Categories, c.Category()) {
			continue
		}
		// Access gate: a check that needs the active mode is skipped when it is
		// off. No check can exceed the declared, read-only envelope.
		if c.Access().NeedsActive() && !opts.Active {
			continue
		}
		res.CheckCount++
		res.Findings = append(res.Findings, runOne(c, ctx, &res)...)
	}

	sort.SliceStable(res.Findings, func(i, j int) bool {
		si, sj := res.Findings[i].WeightedScore(), res.Findings[j].WeightedScore()
		if si != sj {
			return si > sj
		}
		return res.Findings[i].ID < res.Findings[j].ID
	})
	return res
}

// runOne evaluates a check, converting a panic into a check error so one buggy
// check cannot abort the whole assessment.
func runOne(c checks.Check, ctx checks.Context, res *Result) (out []findings.Finding) {
	defer func() {
		if r := recover(); r != nil {
			res.CheckErrors = append(res.CheckErrors, CheckError{
				Check:    c.Name(),
				Category: string(c.Category()),
				Error:    fmt.Sprintf("panic: %v", r),
			})
			out = nil
		}
	}()
	return c.Evaluate(ctx)
}

func containsCategory(cats []findings.Category, c findings.Category) bool {
	for _, x := range cats {
		if x == c {
			return true
		}
	}
	return false
}
