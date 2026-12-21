// Package advisories is the single source of truth for the CVE/advisory
// metadata that EscapeWatch's version- and kernel-driven checks cite. Centralizing
// it keeps reference URLs, affected-version summaries, and severities consistent
// across checks and lets the catalog be listed on its own (escapewatch
// --advisories). The data is static reference material: it performs no I/O and
// makes no network calls.
package advisories

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/litemars/escapewatch/internal/findings"
)

// Advisory is one curated CVE/advisory record. Severity is EscapeWatch's own
// rating, kept in step with the severity the corresponding check assigns; it is
// not an official CVSS score.
type Advisory struct {
	ID         string            `json:"id"`                // canonical CVE id
	Aliases    []string          `json:"aliases,omitempty"` // other CVE ids fixed by the same disclosure
	Component  string            `json:"component"`         // runc, containerd, cri-o, buildkit, linux-kernel
	Title      string            `json:"title"`             // short human name
	Affected   string            `json:"affected"`          // affected/fixed version summary
	Severity   findings.Severity `json:"severity"`          // EscapeWatch advisory severity
	References []string          `json:"references"`        // canonical reference URLs
}

// catalog is keyed by canonical CVE id. Keep entries in step with the checks
// that cite them (see TestEveryCitedAdvisoryExists).
var catalog = map[string]Advisory{
	"CVE-2019-5736": {
		ID:        "CVE-2019-5736",
		Component: "runc",
		Title:     "runc /proc/self/exe overwrite container-to-host breakout",
		Affected:  "runc before 1.0.0-rc7 (Docker before 18.09.2)",
		Severity:  findings.SevCritical,
		References: []string{
			"https://unit42.paloaltonetworks.com/breaking-docker-via-runc-explaining-cve-2019-5736/",
			"https://nvd.nist.gov/vuln/detail/CVE-2019-5736",
		},
	},
	"CVE-2020-15257": {
		ID:        "CVE-2020-15257",
		Component: "containerd",
		Title:     "containerd-shim API exposed to host-network containers",
		Affected:  "containerd 1.3.0–1.3.8 and 1.4.0–1.4.2; fixed in 1.3.9 / 1.4.3",
		Severity:  findings.SevHigh,
		References: []string{
			"https://www.sentinelone.com/vulnerability-database/cve-2020-15257/",
			"https://www.nccgroup.com/research/technical-advisory-containerd-containerd-shim-api-exposed-to-host-network-containers-cve-2020-15257/",
			"https://github.com/containerd/containerd/security/advisories/GHSA-36xw-fx78-c5r4",
		},
	},
	"CVE-2021-30465": {
		ID:        "CVE-2021-30465",
		Component: "runc",
		Title:     "runc symlink-exchange mount TOCTOU breakout",
		Affected:  "runc before 1.0.1",
		Severity:  findings.SevHigh,
		References: []string{
			"https://github.com/opencontainers/runc/security/advisories/GHSA-c3xm-pvg7-gh7r",
			"https://nvd.nist.gov/vuln/detail/CVE-2021-30465",
		},
	},
	"CVE-2022-0492": {
		ID:        "CVE-2022-0492",
		Component: "linux-kernel",
		Title:     "cgroup v1 release_agent host escape",
		Affected:  "Linux cgroup v1 release_agent; exploitable with CAP_SYS_ADMIN or an unguarded cgroup mount",
		Severity:  findings.SevHigh,
		References: []string{
			"https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-0492",
		},
	},
	"CVE-2022-0811": {
		ID:        "CVE-2022-0811",
		Component: "cri-o",
		Title:     "CRI-O cr8escape (sysctl core_pattern injection)",
		Affected:  "CRI-O 1.19–1.23 before 1.19.6 / 1.20.7 / 1.21.6 / 1.22.3 / 1.23.2",
		Severity:  findings.SevCritical,
		References: []string{
			"https://www.sentinelone.com/vulnerability-database/cve-2022-0811/",
			"https://www.sysdig.com/blog/cve-2022-0811-cri-o",
		},
	},
	"CVE-2022-0847": {
		ID:        "CVE-2022-0847",
		Component: "linux-kernel",
		Title:     "Dirty Pipe",
		Affected:  "Linux 5.8 before 5.10.102 / 5.15.25 / 5.16.11 (fixed in 5.17)",
		Severity:  findings.SevMedium,
		References: []string{
			"https://www.picussecurity.com/resource/linux-dirty-pipe-cve-2022-0847-vulnerability-exploitation-explained",
			"https://snyk.io/blog/dirty-pipe-vulnerability-cve-2022-0847-containerized-applications/",
		},
	},
	"CVE-2023-0386": {
		ID:        "CVE-2023-0386",
		Aliases:   []string{"CVE-2023-2640", "CVE-2023-32629"},
		Component: "linux-kernel",
		Title:     "GameOver(lay) OverlayFS copy-up privilege escalation",
		Affected:  "Linux OverlayFS before 6.2; distribution backport status varies",
		Severity:  findings.SevMedium,
		References: []string{
			"https://www.crowdstrike.com/en-us/blog/crowdstrike-discovers-new-container-exploit/",
			"https://securitylabs.datadoghq.com/articles/overlayfs-cve-2023-0386/",
		},
	},
	"CVE-2023-6817": {
		ID:        "CVE-2023-6817",
		Component: "linux-kernel",
		Title:     "io_uring use-after-free",
		Affected:  "Linux io_uring; fixed in 6.6.3",
		Severity:  findings.SevHigh,
		References: []string{
			"https://www.cvedetails.com/cve/CVE-2023-6817/",
		},
	},
	"CVE-2024-0582": {
		ID:        "CVE-2024-0582",
		Component: "linux-kernel",
		Title:     "io_uring use-after-free (buffer ring)",
		Affected:  "Linux io_uring; fixed in 6.6.14",
		Severity:  findings.SevHigh,
		References: []string{
			"https://www.cvedetails.com/cve/CVE-2024-0582/",
		},
	},
	"CVE-2024-21626": {
		ID:        "CVE-2024-21626",
		Component: "runc",
		Title:     "runc working-directory / leaked-fd breakout (Leaky Vessels)",
		Affected:  "runc before 1.1.12",
		Severity:  findings.SevCritical,
		References: []string{
			"https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv",
			"https://labs.withsecure.com/publications/runc-working-directory-breakout--cve-2024-21626",
		},
	},
	"CVE-2024-23651": {
		ID:        "CVE-2024-23651",
		Aliases:   []string{"CVE-2024-23652", "CVE-2024-23653"},
		Component: "buildkit",
		Title:     "BuildKit Leaky Vessels (build-time container escape)",
		Affected:  "BuildKit before 0.12.5",
		Severity:  findings.SevHigh,
		References: []string{
			"https://www.wiz.io/blog/leaky-vessels-container-escape-vulnerabilities",
			"https://www.sentinelone.com/vulnerability-database/cve-2024-23653/",
		},
	},
	"CVE-2025-31133": {
		ID:        "CVE-2025-31133",
		Aliases:   []string{"CVE-2025-52565", "CVE-2025-52881"},
		Component: "runc",
		Title:     "runc 2025 mount-race trinity",
		Affected:  "runc 1.2.0–1.2.7, 1.3.0–1.3.2, 1.4.0-rc.0–rc.2; fixed in 1.2.8 / 1.3.3 / 1.4.0-rc.3",
		Severity:  findings.SevCritical,
		References: []string{
			"https://github.com/opencontainers/runc/security/advisories/GHSA-cgrx-mc8f-2prm",
			"https://fortiguard.fortinet.com/threat-signal-report/6248",
		},
	},
}

// Get returns the advisory identified by id, matching either a canonical id or
// any alias.
func Get(id string) (Advisory, bool) {
	if a, ok := catalog[id]; ok {
		return a, true
	}
	for _, a := range catalog {
		for _, alias := range a.Aliases {
			if alias == id {
				return a, true
			}
		}
	}
	return Advisory{}, false
}

// All returns every advisory, ordered by canonical id for determinism.
func All() []Advisory {
	out := make([]Advisory, 0, len(catalog))
	for _, a := range catalog {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ByComponent returns advisories for one component, ordered by id.
func ByComponent(component string) []Advisory {
	var out []Advisory
	for _, a := range All() {
		if a.Component == component {
			out = append(out, a)
		}
	}
	return out
}

// Refs returns the deduplicated union of reference URLs for the given advisory
// ids, in id order then catalog order. Unknown ids are skipped, so checks cite
// the catalog by id and never carry stale URLs. It always returns a non-nil
// slice when at least one id resolves.
func Refs(ids ...string) []string {
	var out []string
	seen := map[string]bool{}
	for _, id := range ids {
		a, ok := Get(id)
		if !ok {
			continue
		}
		for _, ref := range a.References {
			if !seen[ref] {
				seen[ref] = true
				out = append(out, ref)
			}
		}
	}
	return out
}

// Text renders the catalog as a deterministic human-readable listing.
func Text() string {
	all := All()
	var b strings.Builder
	fmt.Fprintf(&b, "EscapeWatch advisory catalog (%d advisories)\n", len(all))
	for _, a := range all {
		b.WriteString("\n")
		fmt.Fprintf(&b, "%s  [%s]  %s\n", a.ID, a.Severity, a.Component)
		fmt.Fprintf(&b, "  %s\n", a.Title)
		if len(a.Aliases) > 0 {
			fmt.Fprintf(&b, "  aliases: %s\n", strings.Join(a.Aliases, ", "))
		}
		fmt.Fprintf(&b, "  affected: %s\n", a.Affected)
		if len(a.References) > 0 {
			b.WriteString("  references:\n")
			for _, ref := range a.References {
				fmt.Fprintf(&b, "    - %s\n", ref)
			}
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// JSON renders the catalog (ordered by id) as indented JSON.
func JSON() (string, error) {
	data, err := json.MarshalIndent(All(), "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
}
