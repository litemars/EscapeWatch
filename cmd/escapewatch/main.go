// Command escapewatch is the Go implementation of the EscapeWatch defensive,
// read-only container-to-host isolation assessment. The default scan is
// local-only and makes no network calls; --active adds bounded, read-only
// network/API reads. See docs/safety-contract.md.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/litemars/escapewatch/internal/advisories"
	"github.com/litemars/escapewatch/internal/evaluation"
	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
	"github.com/litemars/escapewatch/internal/meta"
	"github.com/litemars/escapewatch/internal/output"
)

// version is the reported build version. It defaults to the in-tree
// meta.Version and is overridden at release time by the linker
// (-X main.version=<tag>), so a goreleaser build prints its git tag.
var version = meta.Version

var allCategories = []findings.Category{
	findings.CatPrivileges, findings.CatFilesystem, findings.CatNamespaces,
	findings.CatKubernetes, findings.CatCloud, findings.CatSockets,
	findings.CatSecrets, findings.CatRuntime, findings.CatKernel, findings.CatChain,
}

var severityOrder = []findings.Severity{
	findings.SevCritical, findings.SevHigh, findings.SevMedium,
	findings.SevLow, findings.SevInfo,
}

// categoryList is a repeatable / comma-separated --category flag.
type categoryList []findings.Category

func (c *categoryList) String() string {
	parts := make([]string, 0, len(*c))
	for _, x := range *c {
		parts = append(parts, string(x))
	}
	return strings.Join(parts, ",")
}

func (c *categoryList) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		cat, ok := parseCategory(part)
		if !ok {
			return fmt.Errorf("unknown category %q", part)
		}
		*c = append(*c, cat)
	}
	return nil
}

func parseCategory(v string) (findings.Category, bool) {
	for _, c := range allCategories {
		if string(c) == v {
			return c, true
		}
	}
	return "", false
}

func parseSeverity(v string) (findings.Severity, bool) {
	for _, s := range severityOrder {
		if string(s) == v {
			return s, true
		}
	}
	return "", false
}

func main() {
	os.Exit(run(os.Args[1:]))
}

// emit writes out to outPath (or stdout when empty) and returns a process exit
// code: 0 on success, 2 on write failure.
func emit(out, outPath string) int {
	if outPath != "" {
		if err := os.WriteFile(outPath, []byte(out+"\n"), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "failed to write %s: %v\n", outPath, err)
			return 2
		}
		fmt.Fprintf(os.Stderr, "Report written to %s\n", outPath)
		return 0
	}
	fmt.Println(out)
	return 0
}

func run(args []string) int {
	fs := flag.NewFlagSet("escapewatch", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: escapewatch [flags]\n\n")
		fmt.Fprintf(fs.Output(), "Defensive, read-only container-to-host isolation assessment.\n\n")
		fs.PrintDefaults()
	}

	var (
		format       string
		outPath      string
		cats         categoryList
		active       bool
		ci           bool
		failOn       string
		noColor      bool
		showVersion  bool
		listAdvisory bool
	)
	fs.StringVar(&format, "format", "terminal", "Output format: terminal, compact, json, sarif")
	fs.StringVar(&format, "f", "terminal", "Output format (shorthand)")
	fs.StringVar(&outPath, "output", "", "Write output to file instead of stdout")
	fs.StringVar(&outPath, "o", "", "Write output to file (shorthand)")
	fs.Var(&cats, "category", "Restrict to a check category (repeatable or comma-separated)")
	fs.Var(&cats, "c", "Restrict to a check category (shorthand)")
	fs.BoolVar(&active, "active", false, "Allow bounded, read-only network/API reads; never mutates state")
	fs.BoolVar(&ci, "ci", false, "CI mode: non-zero exit when findings exceed the threshold")
	fs.StringVar(&failOn, "fail-on", "high", "Minimum severity to fail CI: critical, high, medium, low, info")
	fs.BoolVar(&noColor, "no-color", false, "Disable colored output (Go output is plain text)")
	fs.BoolVar(&showVersion, "version", false, "Print version and exit")
	fs.BoolVar(&listAdvisory, "advisories", false, "List the CVE/advisory catalog and exit (honors --format json)")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	_ = noColor // accepted for CLI compatibility; Go output is already plain

	if showVersion {
		fmt.Printf("escapewatch %s\n", version)
		return 0
	}
	if format != "terminal" && format != "compact" && format != "json" && format != "sarif" {
		fmt.Fprintf(os.Stderr, "unknown --format %q (want terminal, compact, json, or sarif)\n", format)
		return 2
	}
	if listAdvisory {
		var body string
		if format == "json" {
			s, err := advisories.JSON()
			if err != nil {
				fmt.Fprintf(os.Stderr, "failed to render advisories: %v\n", err)
				return 2
			}
			body = s
		} else {
			body = advisories.Text()
		}
		return emit(body, outPath)
	}
	if _, ok := parseSeverity(failOn); !ok {
		fmt.Fprintf(os.Stderr, "unknown --fail-on %q\n", failOn)
		return 2
	}

	res := evaluation.Run(evidence.OSSource{}, evaluation.Options{
		Categories: []findings.Category(cats),
		Active:     active,
	})

	var out string
	switch format {
	case "json":
		s, err := output.JSON(res)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to render JSON: %v\n", err)
			return 2
		}
		out = s
	case "sarif":
		s, err := output.SARIF(res)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to render SARIF: %v\n", err)
			return 2
		}
		out = s
	case "compact":
		out = output.Text(res, true)
	default:
		out = output.Text(res, false)
	}

	if code := emit(out, outPath); code != 0 {
		return code
	}

	if ci {
		if len(res.CheckErrors) > 0 {
			fmt.Fprintf(os.Stderr, "CI ERROR: assessment incomplete (%d check error(s))\n", len(res.CheckErrors))
			return 2
		}
		threshold, _ := parseSeverity(failOn)
		count := 0
		for _, f := range res.Findings {
			if f.Severity.Rank() <= threshold.Rank() {
				count++
			}
		}
		if count > 0 {
			fmt.Fprintf(os.Stderr, "CI FAIL: %d finding(s) at or above %s severity\n", count, failOn)
			return 1
		}
	}
	return 0
}
