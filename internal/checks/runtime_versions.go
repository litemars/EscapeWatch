package checks

import (
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/litemars/escapewatch/internal/advisories"
	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

// verTuple is a parsed SemVer: major, minor, patch, and rc. rc == 0 is a stable
// release; rc == -(N+1) encodes "-rc.N" and sorts before the stable release.
type verTuple [4]int

const semverPattern = `v?(\d+\.\d+\.\d+(?:-rc\.\d+)?)`

var semverRe = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?`)

// namedVersionRes match a runtime-prefixed version string, so a Go or libc
// SemVer embedded in a runtime binary is not mistaken for the runtime release.
var namedVersionRes = map[string]*regexp.Regexp{
	"runc":       regexp.MustCompile(`(?i)\brunc(?:[ -]version)?[\s":=]+` + semverPattern),
	"containerd": regexp.MustCompile(`(?i)\bcontainerd(?:[ -]version)?[\s":=]+` + semverPattern),
	"crio":       regexp.MustCompile(`(?i)\bcri-?o(?:[ -]version)?[\s":=]+` + semverPattern),
	"buildkit":   regexp.MustCompile(`(?i)\bbuildkitd?(?:[ -]version)?[\s":=]+` + semverPattern),
}

// parseSemver parses a SemVer (optionally with -rc.N) into a verTuple.
func parseSemver(version string) (verTuple, bool) {
	m := semverRe.FindStringSubmatch(strings.TrimSpace(version))
	if m == nil {
		return verTuple{}, false
	}
	maj, _ := strconv.Atoi(m[1])
	min, _ := strconv.Atoi(m[2])
	patch, _ := strconv.Atoi(m[3])
	rc := 0
	if m[4] != "" {
		n, _ := strconv.Atoi(m[4])
		rc = -(n + 1)
	}
	return verTuple{maj, min, patch, rc}, true
}

// rcKey orders the rc component: stable (rc==0) sorts after any -rc.N.
func rcKey(rc int) (int, int) {
	if rc == 0 {
		return 1, 0
	}
	return 0, -rc - 1
}

// verLt reports a < b, with -rc.N ordered before the matching stable release.
func verLt(a, b verTuple) bool {
	for i := 0; i < 3; i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	ak0, ak1 := rcKey(a[3])
	bk0, bk1 := rcKey(b[3])
	if ak0 != bk0 {
		return ak0 < bk0
	}
	return ak1 < bk1
}

// verInRange reports min <= v < max.
func verInRange(v, min, max verTuple) bool {
	return !verLt(v, min) && verLt(v, max)
}

// runtimeKeyFor maps a set of binary names to a named-version regex key.
func runtimeKeyFor(binaryNames []string) string {
	has := func(n string) bool {
		for _, b := range binaryNames {
			if b == n {
				return true
			}
		}
		return false
	}
	switch {
	case has("runc"):
		return "runc"
	case has("containerd"):
		return "containerd"
	case has("crio") || has("cri-o"):
		return "crio"
	case has("buildkitd") || has("buildctl"):
		return "buildkit"
	}
	return ""
}

// scanBinaryForVersion reads a binary and returns a runtime-prefixed version
// string, if present. It reads file contents for this specific inspection only.
func scanBinaryForVersion(src evidence.Source, path string, binaryNames []string) string {
	re := namedVersionRes[runtimeKeyFor(binaryNames)]
	if re == nil {
		return ""
	}
	data, ok := src.ReadFile(path)
	if !ok {
		return ""
	}
	if m := re.FindStringSubmatch(data); m != nil {
		return m[1]
	}
	return ""
}

// readRuntimeVersion finds a runtime binary's version from read-only metadata:
// the /proc/<pid>/exe symlink identifies the binary, then the version is read
// from /proc/<pid>/cmdline or by scanning the binary. It never executes the
// binary — the safety contract forbids host command execution — so it omits the
// Python reference's `exe --version` subprocess call. Returns (version, path);
// either may be empty. Runtime processes are only visible when the host PID
// namespace is shared, which the /proc/2 kthreadd gate confirms.
func readRuntimeVersion(src evidence.Source, binaryNames []string) (version, binaryPath string) {
	comm, ok := src.ReadFile("/proc/2/comm")
	if !ok || strings.TrimSpace(comm) != "kthreadd" {
		return "", ""
	}
	nameSet := map[string]bool{}
	for _, n := range binaryNames {
		nameSet[n] = true
	}
	re := namedVersionRes[runtimeKeyFor(binaryNames)]

	for _, pid := range listPIDs(src) {
		exe := "/proc/" + pid + "/exe"
		target, ok := src.ReadLink(exe)
		if !ok {
			continue
		}
		if !nameSet[strings.ToLower(path.Base(target))] {
			continue
		}
		binaryPath = target

		if cmdline, ok := src.ReadFile("/proc/" + pid + "/cmdline"); ok && re != nil {
			cmd := strings.ReplaceAll(cmdline, "\x00", " ")
			if m := re.FindStringSubmatch(cmd); m != nil {
				return m[1], binaryPath
			}
		}
		if v := scanBinaryForVersion(src, exe, binaryNames); v != "" {
			return v, binaryPath
		}
	}
	return "", binaryPath
}

// inconclusiveRuntime builds the "detected but version unreadable" finding.
// Missing version evidence is first-class: the state is explicitly inconclusive
// rather than the default derivation.
func inconclusiveRuntime(id, title, evidence, why, remediation string, conf findings.Confidence, refs []string) findings.Finding {
	return findings.Finding{
		ID:           id,
		Title:        title,
		Severity:     findings.SevInfo,
		Confidence:   conf,
		Category:     findings.CatRuntime,
		State:        findings.StateInconclusive,
		Evidence:     evidence,
		WhyItMatters: why,
		Remediation:  remediation,
		References:   refs,
	}
}

// RuncVersionCVE2024Check flags runc < 1.1.12 (CVE-2024-21626), EW-RT-001.
type RuncVersionCVE2024Check struct{}

func (RuncVersionCVE2024Check) ID() string                     { return "EW-RT-001" }
func (RuncVersionCVE2024Check) Name() string                   { return "runc-cve-2024-21626" }
func (RuncVersionCVE2024Check) Category() findings.Category    { return findings.CatRuntime }
func (RuncVersionCVE2024Check) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c RuncVersionCVE2024Check) Evaluate(ctx Context) []findings.Finding {
	version, binaryPath := readRuntimeVersion(ctx.Src, []string{"runc"})
	if version == "" && binaryPath == "" {
		return nil
	}
	if v, ok := parseSemver(version); ok {
		if !verLt(v, verTuple{1, 1, 12, 0}) {
			return nil
		}
		return []findings.Finding{{
			ID:           "EW-RT-001",
			Title:        "runc " + version + " vulnerable to CVE-2024-21626",
			Severity:     findings.SevCritical,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatRuntime,
			Evidence:     "runc version " + version + " — vulnerable to CVE-2024-21626 (fixed in 1.1.12)",
			WhyItMatters: "CVE-2024-21626: runc leaks a host-cgroup file descriptor; a container working directory set to that fd path escapes the chroot and can overwrite host binaries. Only container-run rights are needed.",
			Remediation:  "Upgrade runc to >= 1.1.12 (Docker >= 25.0.2 / 24.0.9; containerd >= 1.6.28 / 1.7.13); drain and update nodes.",
			References:   advisories.Refs("CVE-2024-21626"),
		}}
	}
	if binaryPath != "" {
		return []findings.Finding{inconclusiveRuntime(
			"EW-RT-001",
			"runc detected but version unreadable (CVE-2024-21626 not ruled out)",
			"runc binary detected at "+binaryPath+" but version could not be read; no CVE applicability decision was made.",
			"runc was detected but its version is unknown. CVE-2024-21626 affects all runc before 1.1.12 — verify the version manually.",
			"Determine the runc version (runc --version) and upgrade to >= 1.1.12 if needed.",
			findings.ConfLow, advisories.Refs("CVE-2024-21626"))}
	}
	return nil
}

// RuncVersion2025Check flags the runc 2025 trinity (CVE-2025-31133 / 52565 /
// 52881), EW-RT-002.
type RuncVersion2025Check struct{}

func (RuncVersion2025Check) ID() string                     { return "EW-RT-002" }
func (RuncVersion2025Check) Name() string                   { return "runc-cve-2025-trinity" }
func (RuncVersion2025Check) Category() findings.Category    { return findings.CatRuntime }
func (RuncVersion2025Check) Access() evidence.AccessProfile { return evidence.LocalOnly }

var runc2025Ranges = [][2]verTuple{
	{{0, 0, 0, 0}, {1, 2, 8, 0}},
	{{1, 3, 0, -2}, {1, 3, 3, 0}},
	{{1, 4, 0, -2}, {1, 4, 0, -4}},
}

func (c RuncVersion2025Check) Evaluate(ctx Context) []findings.Finding {
	version, binaryPath := readRuntimeVersion(ctx.Src, []string{"runc"})
	if version == "" && binaryPath == "" {
		return nil
	}
	v, ok := parseSemver(version)
	if !ok {
		if binaryPath != "" {
			return []findings.Finding{inconclusiveRuntime(
				"EW-RT-002",
				"runc detected but version unreadable (2025 trinity not ruled out)",
				"runc binary at "+binaryPath+" — version could not be parsed.",
				"CVE-2025-31133 / 52565 / 52881 affect runc 1.2.0–1.2.7, 1.3.0–1.3.2, and 1.4.0-rc.0–rc.2. Verify the version manually.",
				"Upgrade runc to 1.2.8+, 1.3.3+, or 1.4.0-rc.3+.",
				findings.ConfLow, advisories.Refs("CVE-2025-31133"))}
		}
		return nil
	}
	vulnerable := false
	for _, r := range runc2025Ranges {
		if verInRange(v, r[0], r[1]) {
			vulnerable = true
			break
		}
	}
	if !vulnerable {
		return nil
	}
	return []findings.Finding{{
		ID:           "EW-RT-002",
		Title:        "runc " + version + " vulnerable to CVE-2025-31133 / 52565 / 52881",
		Severity:     findings.SevCritical,
		Confidence:   findings.ConfHigh,
		Category:     findings.CatRuntime,
		Evidence:     "runc " + version + " — vulnerable to the 2025 mount-race trinity (CVE-2025-31133 / 52565 / 52881). Fixed in 1.2.8 / 1.3.3 / 1.4.0-rc.3.",
		WhyItMatters: "Three mount-handling race conditions let a container started with a crafted mount config redirect writes to protected procfs paths (e.g. core_pattern), bypassing maskedPaths and reaching host execution. Only container-start rights are needed.",
		Remediation:  "Upgrade runc to 1.2.8+, 1.3.3+, or 1.4.0-rc.3+; confirm with runc --version on each node.",
		References:   advisories.Refs("CVE-2025-31133"),
	}}
}

// ContainerdAbstractSocketCheck flags containerd 1.3.0–1.3.8 / 1.4.0–1.4.2
// (CVE-2020-15257), EW-RT-003, escalating when host networking is shared.
type ContainerdAbstractSocketCheck struct{}

func (ContainerdAbstractSocketCheck) ID() string                     { return "EW-RT-003" }
func (ContainerdAbstractSocketCheck) Name() string                   { return "containerd-cve-2020-15257" }
func (ContainerdAbstractSocketCheck) Category() findings.Category    { return findings.CatRuntime }
func (ContainerdAbstractSocketCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

var containerd15257Ranges = [][2]verTuple{
	{{1, 3, 0, 0}, {1, 3, 9, 0}},
	{{1, 4, 0, 0}, {1, 4, 3, 0}},
}

func (c ContainerdAbstractSocketCheck) Evaluate(ctx Context) []findings.Finding {
	version, binaryPath := readRuntimeVersion(ctx.Src, []string{"containerd"})
	if version == "" && binaryPath == "" {
		return nil
	}
	v, parsed := parseSemver(version)
	vulnerable := false
	if parsed {
		for _, r := range containerd15257Ranges {
			if verInRange(v, r[0], r[1]) {
				vulnerable = true
				break
			}
		}
		if !vulnerable {
			return nil
		}
	}

	if vulnerable {
		net1, ok1 := readNSInode(ctx.Src, "1", "net")
		net2, ok2 := readNSInode(ctx.Src, "2", "net")
		hostNet := ok1 && ok2 && net1 == net2
		sev := findings.SevHigh
		ev := "containerd " + version + " — vulnerable to CVE-2020-15257 (fixed in 1.3.9 / 1.4.3)."
		if hostNet {
			sev = findings.SevCritical
			ev += " containerd-shim API abstract socket is reachable from the host network namespace."
		}
		return []findings.Finding{{
			ID:           "EW-RT-003",
			Title:        "containerd " + version + " vulnerable to CVE-2020-15257",
			Severity:     sev,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatRuntime,
			Evidence:     ev,
			WhyItMatters: "The containerd-shim API is exposed over an abstract socket in the root network namespace. A host-networked UID 0 workload can drive it to launch privileged containers with host mounts (CVE-2020-15257).",
			Remediation:  "Upgrade containerd to >= 1.3.9 / 1.4.3 and avoid host networking for untrusted workloads.",
			References:   advisories.Refs("CVE-2020-15257"),
		}}
	}
	if binaryPath != "" {
		return []findings.Finding{inconclusiveRuntime(
			"EW-RT-003",
			"containerd detected but version unreadable",
			"containerd binary at "+binaryPath+" — version could not be determined; CVE-2020-15257 not ruled out.",
			"containerd 1.3.0–1.3.8 and 1.4.0–1.4.2 are vulnerable to CVE-2020-15257 abstract-socket abuse.",
			"Verify containerd --version and upgrade to >= 1.3.9 / 1.4.3 if needed.",
			findings.ConfLow, advisories.Refs("CVE-2020-15257"))}
	}
	return nil
}

// CRIOVersionCheck flags CRI-O 1.19–1.23 before patch (CVE-2022-0811,
// cr8escape), EW-RT-004.
type CRIOVersionCheck struct{}

func (CRIOVersionCheck) ID() string                     { return "EW-RT-004" }
func (CRIOVersionCheck) Name() string                   { return "crio-cve-2022-0811" }
func (CRIOVersionCheck) Category() findings.Category    { return findings.CatRuntime }
func (CRIOVersionCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

var crio0811Ranges = [][2]verTuple{
	{{1, 19, 0, 0}, {1, 19, 6, 0}},
	{{1, 20, 0, 0}, {1, 20, 7, 0}},
	{{1, 21, 0, 0}, {1, 21, 6, 0}},
	{{1, 22, 0, 0}, {1, 22, 3, 0}},
	{{1, 23, 0, 0}, {1, 23, 2, 0}},
}

var pinnsPaths = []string{"/usr/libexec/crio/pinns", "/usr/bin/pinns"}

func (c CRIOVersionCheck) Evaluate(ctx Context) []findings.Finding {
	crioPresent := ctx.Src.Exists("/run/crio/crio.sock") || ctx.Src.Exists("/var/run/crio/crio.sock")
	version, binaryPath := readRuntimeVersion(ctx.Src, []string{"crio", "cri-o"})
	if version != "" || binaryPath != "" {
		crioPresent = true
	}
	if !crioPresent {
		return nil
	}

	pinns := ""
	for _, p := range pinnsPaths {
		if ctx.Src.Exists(p) {
			pinns = p
			break
		}
	}
	if pinns == "" {
		pinns = "absent"
	}

	if v, ok := parseSemver(version); ok {
		vulnerable := false
		for _, r := range crio0811Ranges {
			if verInRange(v, r[0], r[1]) {
				vulnerable = true
				break
			}
		}
		if !vulnerable {
			return nil
		}
		return []findings.Finding{{
			ID:           "EW-RT-004",
			Title:        "CRI-O " + version + " vulnerable to CVE-2022-0811 (cr8escape)",
			Severity:     findings.SevCritical,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatRuntime,
			Evidence:     "CRI-O version " + version + " — vulnerable to CVE-2022-0811 (cr8escape). pinns at " + pinns + ". Fixed in 1.19.6 / 1.20.7 / 1.21.6 / 1.22.3 / 1.23.2.",
			WhyItMatters: "CRI-O's pinns applies pod sysctl annotations without sanitizing special characters, letting a pod creator set kernel.core_pattern to a host-run helper — root code execution on the node with only pod-create rights.",
			Remediation:  "Upgrade CRI-O to a patched release and enforce PodSecurity 'restricted' to block unsafe sysctl annotations.",
			References:   advisories.Refs("CVE-2022-0811"),
		}}
	}
	return []findings.Finding{inconclusiveRuntime(
		"EW-RT-004",
		"CRI-O present but version unreadable",
		"CRI-O detected (binary="+orValue(binaryPath, "socket only")+", pinns="+pinns+") but version could not be parsed; CVE-2022-0811 not ruled out.",
		"CRI-O 1.19–1.23 before patch are vulnerable to CVE-2022-0811 core_pattern injection.",
		"Verify crio --version and patch if needed.",
		findings.ConfMedium, advisories.Refs("CVE-2022-0811"))}
}

// BuildKitVersionCheck flags BuildKit < 0.12.5 (Leaky Vessels), EW-RT-005.
type BuildKitVersionCheck struct{}

func (BuildKitVersionCheck) ID() string                     { return "EW-RT-005" }
func (BuildKitVersionCheck) Name() string                   { return "buildkit-leaky-vessels" }
func (BuildKitVersionCheck) Category() findings.Category    { return findings.CatRuntime }
func (BuildKitVersionCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

var buildkitSockets = []string{"/run/buildkit/buildkitd.sock", "/var/run/buildkit/buildkitd.sock"}

func (c BuildKitVersionCheck) Evaluate(ctx Context) []findings.Finding {
	socketPresent := false
	for _, p := range buildkitSockets {
		if ctx.Src.Exists(p) {
			socketPresent = true
			break
		}
	}
	version, binaryPath := readRuntimeVersion(ctx.Src, []string{"buildkitd", "buildctl"})
	if !socketPresent && version == "" && binaryPath == "" {
		return nil
	}
	if v, ok := parseSemver(version); ok {
		if !verLt(v, verTuple{0, 12, 5, 0}) {
			return nil
		}
		return []findings.Finding{{
			ID:           "EW-RT-005",
			Title:        "BuildKit " + version + " vulnerable to Leaky Vessels",
			Severity:     findings.SevHigh,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatRuntime,
			Evidence:     "BuildKit version " + version + " — vulnerable to CVE-2024-23651/23652/23653 (Leaky Vessels). Fixed in 0.12.5.",
			WhyItMatters: "Three BuildKit flaws let a malicious Dockerfile or base image win mount TOCTOU races, delete host files via symlink, or run builds with insecure (privileged) entitlement — reaching the host filesystem during image builds.",
			Remediation:  "Upgrade BuildKit to >= 0.12.5 (Docker Desktop >= 4.28.0) and avoid --allow security.insecure.",
			References:   advisories.Refs("CVE-2024-23651"),
		}}
	}
	return []findings.Finding{inconclusiveRuntime(
		"EW-RT-005",
		"BuildKit detected but version unreadable",
		"BuildKit detected (socket="+boolStr(socketPresent)+", binary="+orValue(binaryPath, "unknown")+"); version could not be parsed, Leaky Vessels not ruled out.",
		"BuildKit < 0.12.5 is vulnerable to three Leaky Vessels CVEs.",
		"Upgrade BuildKit to >= 0.12.5.",
		findings.ConfMedium, advisories.Refs("CVE-2024-23651"))}
}

// RuncCVE20195736Check flags runc < 1.0.0-rc7 (CVE-2019-5736), EW-RT-006.
type RuncCVE20195736Check struct{}

func (RuncCVE20195736Check) ID() string                     { return "EW-RT-006" }
func (RuncCVE20195736Check) Name() string                   { return "runc-cve-2019-5736" }
func (RuncCVE20195736Check) Category() findings.Category    { return findings.CatRuntime }
func (RuncCVE20195736Check) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c RuncCVE20195736Check) Evaluate(ctx Context) []findings.Finding {
	version, binaryPath := readRuntimeVersion(ctx.Src, []string{"runc"})
	if version == "" && binaryPath == "" {
		return nil
	}
	if v, ok := parseSemver(version); ok {
		if !verLt(v, verTuple{1, 0, 0, 7}) {
			return nil
		}
		return []findings.Finding{{
			ID:           "EW-RT-006",
			Title:        "runc " + version + " vulnerable to CVE-2019-5736 (/proc/self/exe overwrite)",
			Severity:     findings.SevCritical,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatRuntime,
			Evidence:     "runc version " + version + " — vulnerable to CVE-2019-5736 (fixed in runc 1.0.0-rc7, Docker 18.09.2).",
			WhyItMatters: "A malicious container can race runc's /proc/self/exe handle to overwrite the runc binary on the host; the next container start runs the attacker's payload as host root. Only a custom entrypoint is needed.",
			Remediation:  "Upgrade runc to >= 1.0.0-rc7 (Docker >= 18.09.2); replace any pre-rc7 runc immediately.",
			References:   advisories.Refs("CVE-2019-5736"),
		}}
	}
	if binaryPath != "" {
		return []findings.Finding{inconclusiveRuntime(
			"EW-RT-006",
			"runc detected but version unreadable (CVE-2019-5736 not ruled out)",
			"runc binary at "+binaryPath+" — version could not be read; CVE-2019-5736 not ruled out.",
			"runc before 1.0.0-rc7 is vulnerable to CVE-2019-5736 container-to-host binary overwrite. Verify manually.",
			"Run runc --version and upgrade to >= 1.0.0-rc7 / Docker >= 18.09.2 if needed.",
			findings.ConfLow, advisories.Refs("CVE-2019-5736"))}
	}
	return nil
}

// RuncCVE202130465Check flags runc < 1.0.1 (CVE-2021-30465), EW-RT-007.
type RuncCVE202130465Check struct{}

func (RuncCVE202130465Check) ID() string                     { return "EW-RT-007" }
func (RuncCVE202130465Check) Name() string                   { return "runc-cve-2021-30465" }
func (RuncCVE202130465Check) Category() findings.Category    { return findings.CatRuntime }
func (RuncCVE202130465Check) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c RuncCVE202130465Check) Evaluate(ctx Context) []findings.Finding {
	version, binaryPath := readRuntimeVersion(ctx.Src, []string{"runc"})
	if version == "" && binaryPath == "" {
		return nil
	}
	if v, ok := parseSemver(version); ok {
		if !verLt(v, verTuple{1, 0, 1, 0}) {
			return nil
		}
		return []findings.Finding{{
			ID:           "EW-RT-007",
			Title:        "runc " + version + " vulnerable to CVE-2021-30465 (symlink-exchange mount)",
			Severity:     findings.SevHigh,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatRuntime,
			Evidence:     "runc version " + version + " — vulnerable to CVE-2021-30465 (fixed in runc 1.0.1).",
			WhyItMatters: "A TOCTOU race in runc bind-mount handling lets a malicious image swap a directory for a symlink and win the race, bind-mounting arbitrary host directories into the container for read/write access.",
			Remediation:  "Upgrade runc to >= 1.0.1 (Docker >= 20.10.6) and audit bind-mounts swappable with symlinks.",
			References:   advisories.Refs("CVE-2021-30465"),
		}}
	}
	if binaryPath != "" {
		return []findings.Finding{inconclusiveRuntime(
			"EW-RT-007",
			"runc detected but version unreadable (CVE-2021-30465 not ruled out)",
			"runc binary at "+binaryPath+" — version could not be read; CVE-2021-30465 not ruled out.",
			"runc < 1.0.1 is vulnerable to CVE-2021-30465 bind-mount TOCTOU. Verify manually.",
			"Run runc --version and upgrade to >= 1.0.1 / Docker >= 20.10.6 if needed.",
			findings.ConfLow, advisories.Refs("CVE-2021-30465"))}
	}
	return nil
}

// orValue returns v, or alt when v is empty.
func orValue(v, alt string) string {
	if v == "" {
		return alt
	}
	return v
}

// boolStr renders a bool as "true"/"false" for evidence strings.
func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
