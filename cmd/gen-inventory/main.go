// Command gen-inventory regenerates the baseline check inventory from the live
// Go check registry. It writes a machine-readable catalog and a human-readable
// markdown inventory, so neither can drift from the code without being
// regenerated. Finding identifiers are collected from the check source so that
// per-check variant IDs are captured. Run from the repo root:
//
//	go run ./cmd/gen-inventory   (or: make inventory)
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/litemars/escapewatch/internal/checks"
	"github.com/litemars/escapewatch/internal/findings"
	"github.com/litemars/escapewatch/internal/meta"
)

const checksDir = "internal/checks"

// categoryOrder is the canonical category ordering for stable output.
var categoryOrder = []findings.Category{
	findings.CatPrivileges, findings.CatFilesystem, findings.CatNamespaces,
	findings.CatKubernetes, findings.CatCloud, findings.CatSockets,
	findings.CatSecrets, findings.CatRuntime, findings.CatKernel, findings.CatChain,
}

var prefix = map[findings.Category]string{
	findings.CatPrivileges: "EW-PRIV", findings.CatFilesystem: "EW-FS",
	findings.CatNamespaces: "EW-NS", findings.CatKubernetes: "EW-K8S",
	findings.CatCloud: "EW-CLOUD", findings.CatSockets: "EW-SOCK",
	findings.CatSecrets: "EW-SECRET", findings.CatRuntime: "EW-RT",
	findings.CatKernel: "EW-KERN", findings.CatChain: "EW-CHAIN",
}

// disposition records each category's access needs and constraints under the
// defensive, read-only product boundary (see docs/safety-contract.md).
var disposition = map[findings.Category][2]string{
	findings.CatPrivileges: {"preserve", "Local /proc + security-module reads."},
	findings.CatFilesystem: {"preserve", "Local mount/device/cgroup metadata reads."},
	findings.CatNamespaces: {"preserve", "Local namespace + uid_map reads."},
	findings.CatKubernetes: {"preserve (read-only active)", "GET/LIST + non-persistent SelfSubject*Review under --active."},
	findings.CatCloud:      {"preserve (read-only active)", "Endpoint reachability under --active; never retrieves credentials."},
	findings.CatSockets:    {"preserve", "Socket metadata only; never connects to issue control requests."},
	findings.CatSecrets:    {"preserve", "Redacted env/mount inspection."},
	findings.CatRuntime:    {"preserve (potential-exposure only)", "Version fingerprint; must stay potential-exposure (backports)."},
	findings.CatKernel:     {"preserve (potential-exposure only)", "Version/config advisory; must stay potential-exposure."},
	findings.CatChain:      {"preserve", "Composite of local observations; scored once."},
}

var idRe = regexp.MustCompile(`ID:\s*"(EW-[A-Z0-9-]+)"`)

type checkEntry struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

type category struct {
	Category    string       `json:"category"`
	IDPrefix    string       `json:"id_prefix"`
	Disposition string       `json:"disposition"`
	Note        string       `json:"note"`
	Checks      []checkEntry `json:"checks"`
	FindingIDs  []string     `json:"finding_ids"`
}

type catalog struct {
	EscapewatchVersion string     `json:"escapewatch_version"`
	SchemaVersion      string     `json:"schema_version"`
	CheckClassCount    int        `json:"check_class_count"`
	FindingIDCount     int        `json:"finding_id_count"`
	Categories         []category `json:"categories"`
}

// findingIDsByPrefix scans the check source for every emitted finding ID and
// buckets them by category prefix.
func findingIDsByPrefix() (map[string][]string, error) {
	entries, err := os.ReadDir(checksDir)
	if err != nil {
		return nil, err
	}
	byPrefix := map[string]map[string]bool{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(checksDir, name))
		if err != nil {
			return nil, err
		}
		for _, m := range idRe.FindAllStringSubmatch(string(data), -1) {
			id := m[1]
			for _, p := range prefix {
				if strings.HasPrefix(id, p+"-") {
					if byPrefix[p] == nil {
						byPrefix[p] = map[string]bool{}
					}
					byPrefix[p][id] = true
				}
			}
		}
	}
	out := map[string][]string{}
	for p, set := range byPrefix {
		ids := make([]string, 0, len(set))
		for id := range set {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		out[p] = ids
	}
	return out, nil
}

func build() (catalog, error) {
	ids, err := findingIDsByPrefix()
	if err != nil {
		return catalog{}, err
	}

	byCat := map[findings.Category][]checkEntry{}
	for _, c := range checks.Default() {
		byCat[c.Category()] = append(byCat[c.Category()], checkEntry{Name: c.Name(), ID: c.ID()})
	}

	var cats []category
	total := 0
	for _, cat := range categoryOrder {
		entries, ok := byCat[cat]
		if !ok {
			continue
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
		fids := ids[prefix[cat]]
		total += len(fids)
		cats = append(cats, category{
			Category:    string(cat),
			IDPrefix:    prefix[cat],
			Disposition: disposition[cat][0],
			Note:        disposition[cat][1],
			Checks:      entries,
			FindingIDs:  fids,
		})
	}

	return catalog{
		EscapewatchVersion: meta.Version,
		SchemaVersion:      meta.SchemaVersion,
		CheckClassCount:    len(checks.Default()),
		FindingIDCount:     total,
		Categories:         cats,
	}, nil
}

func writeJSON(c catalog) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile("schemas/check-catalog.json", append(data, '\n'), 0o644)
}

func writeMarkdown(c catalog) error {
	var b strings.Builder
	b.WriteString("# EscapeWatch check inventory\n\n")
	b.WriteString("The catalog of checks in the Go implementation, classified against the ")
	b.WriteString("defensive, read-only product boundary. **Generated** by ")
	b.WriteString("`cmd/gen-inventory` (`make inventory`) — do not edit by hand.\n\n")
	fmt.Fprintf(&b, "- EscapeWatch version: `%s`  ·  schema `%s`\n", c.EscapewatchVersion, c.SchemaVersion)
	fmt.Fprintf(&b, "- Registered checks: **%d**  ·  finding identifiers: **%d**\n\n", c.CheckClassCount, c.FindingIDCount)
	b.WriteString("All checks are read-only; none mutates host, runtime, or cluster state. The ")
	b.WriteString("*disposition* records each category's access needs and constraints under the ")
	b.WriteString("[safety contract](safety-contract.md). Finding states follow the ")
	b.WriteString("[evidence model](evidence-model.md).\n\n")
	for _, cat := range c.Categories {
		fmt.Fprintf(&b, "## %s  (`%s-*`)\n\n", cat.Category, cat.IDPrefix)
		fmt.Fprintf(&b, "- **Disposition:** %s — %s\n", cat.Disposition, cat.Note)
		quoted := make([]string, len(cat.FindingIDs))
		for i, id := range cat.FindingIDs {
			quoted[i] = "`" + id + "`"
		}
		fmt.Fprintf(&b, "- **Finding IDs:** %s\n\n", strings.Join(quoted, ", "))
		b.WriteString("| Check | Primary ID |\n|---|---|\n")
		for _, ce := range cat.Checks {
			fmt.Fprintf(&b, "| `%s` | `%s` |\n", ce.Name, ce.ID)
		}
		b.WriteString("\n")
	}
	return os.WriteFile("docs/check-inventory.md", []byte(b.String()), 0o644)
}

func main() {
	c, err := build()
	if err != nil {
		fmt.Fprintln(os.Stderr, "build:", err)
		os.Exit(1)
	}
	if err := writeJSON(c); err != nil {
		fmt.Fprintln(os.Stderr, "json:", err)
		os.Exit(1)
	}
	if err := writeMarkdown(c); err != nil {
		fmt.Fprintln(os.Stderr, "markdown:", err)
		os.Exit(1)
	}
	fmt.Printf("Wrote schemas/check-catalog.json and docs/check-inventory.md (%d checks, %d finding IDs).\n",
		c.CheckClassCount, c.FindingIDCount)
}
