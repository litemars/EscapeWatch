package checks

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/litemars/escapewatch/internal/advisories"
	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

// kernelVer is a parsed kernel version.
type kernelVer struct {
	major, minor, patch int
}

var kernelVerRe = regexp.MustCompile(`(\d+)\.(\d+)\.(\d+)`)
var procVersionRe = regexp.MustCompile(`^Linux version (\S+)`)

// parseKernelVersion extracts major.minor.patch from a version string.
func parseKernelVersion(s string) (kernelVer, bool) {
	if s == "" {
		return kernelVer{}, false
	}
	m := kernelVerRe.FindStringSubmatch(s)
	if m == nil {
		return kernelVer{}, false
	}
	maj, _ := strconv.Atoi(m[1])
	min, _ := strconv.Atoi(m[2])
	patch, _ := strconv.Atoi(m[3])
	return kernelVer{maj, min, patch}, true
}

// kernelVersionString returns the kernel release, preferring the detected
// environment value and falling back to /proc/version.
func kernelVersionString(ctx Context) string {
	if ctx.Env.KernelVersion != "" {
		return ctx.Env.KernelVersion
	}
	pv, ok := ctx.Src.ReadFile("/proc/version")
	if !ok {
		return ""
	}
	if m := procVersionRe.FindStringSubmatch(pv); m != nil {
		return m[1]
	}
	return strings.TrimSpace(pv)
}

// DirtyPipeCheck flags kernels in the CVE-2022-0847 (Dirty Pipe) range
// (EW-KERN-001). Version evidence only; no exploit primitive is run.
type DirtyPipeCheck struct{}

func (DirtyPipeCheck) ID() string                     { return "EW-KERN-001" }
func (DirtyPipeCheck) Name() string                   { return "kernel-dirty-pipe" }
func (DirtyPipeCheck) Category() findings.Category    { return findings.CatKernel }
func (DirtyPipeCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c DirtyPipeCheck) Evaluate(ctx Context) []findings.Finding {
	vs := kernelVersionString(ctx)
	v, ok := parseKernelVersion(vs)
	if !ok {
		if vs == "" {
			return nil
		}
		return []findings.Finding{{
			ID:           "EW-KERN-001",
			Title:        "Kernel version unparseable for Dirty Pipe check",
			Severity:     findings.SevMedium,
			Confidence:   findings.ConfMedium,
			Category:     findings.CatKernel,
			Evidence:     "Kernel version string: " + strconv.Quote(vs),
			WhyItMatters: "The kernel version could not be determined, so CVE-2022-0847 (Dirty Pipe) cannot be ruled out. Manual verification is required.",
			Remediation:  "Confirm the kernel is >= 5.10.102, 5.15.25, 5.16.11, or 5.17 (uname -r).",
			References:   advisories.Refs("CVE-2022-0847"),
		}}
	}

	// Patched in 5.10.102, 5.15.25, 5.16.11, and 5.17+.
	if v.major > 5 {
		return nil
	}
	vulnerable := false
	if v.major == 5 {
		switch {
		case v.minor >= 8 && v.minor <= 9:
			vulnerable = true
		case v.minor == 10 && v.patch < 102:
			vulnerable = true
		case v.minor >= 11 && v.minor <= 14:
			vulnerable = true
		case v.minor == 15 && v.patch < 25:
			vulnerable = true
		case v.minor == 16 && v.patch < 11:
			vulnerable = true
		}
	}
	if !vulnerable {
		return nil
	}
	return []findings.Finding{{
		ID:           "EW-KERN-001",
		Title:        "Kernel " + vs + " vulnerable to Dirty Pipe (CVE-2022-0847)",
		Severity:     findings.SevHigh,
		Confidence:   findings.ConfLow,
		Category:     findings.CatKernel,
		Evidence:     "Kernel " + vs + " is in the CVE-2022-0847 range (patched in 5.10.102 / 5.15.25 / 5.16.11 / 5.17).",
		WhyItMatters: "Dirty Pipe lets an unprivileged local process overwrite read-only page-cache data, including SUID binaries — a deterministic in-container privilege escalation that chains with EW-FS-*/EW-NS-* vectors toward host compromise.",
		Remediation:  "Upgrade the host kernel to >= 5.10.102, 5.15.25, 5.16.11, or 5.17 and reboot.",
		References:   advisories.Refs("CVE-2022-0847"),
		Prerequisites: []string{
			"the node distribution has not backported the Dirty Pipe fix",
			"a suitable readable SUID/capability-bearing target is reachable",
			"required pipe and splice operations are permitted",
		},
	}}
}

// OverlayFSCheck flags GameOver(lay) / CVE-2023-0386 when the kernel is in range
// and overlay + unprivileged user namespaces are available (EW-KERN-002).
type OverlayFSCheck struct{}

func (OverlayFSCheck) ID() string                     { return "EW-KERN-002" }
func (OverlayFSCheck) Name() string                   { return "kernel-overlayfs-gameover" }
func (OverlayFSCheck) Category() findings.Category    { return findings.CatKernel }
func (OverlayFSCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c OverlayFSCheck) Evaluate(ctx Context) []findings.Finding {
	vs := kernelVersionString(ctx)
	v, ok := parseKernelVersion(vs)

	vulnerable := false
	if ok {
		if v.major == 5 && v.minor >= 11 {
			vulnerable = true
		} else if v.major == 6 && v.minor < 2 {
			vulnerable = true
		}
	}

	overlayMounted := false
	if info, ok := ctx.Src.ReadFile("/proc/self/mountinfo"); ok {
		if strings.Contains(info, " - overlay ") || strings.Contains(info, "\toverlay ") {
			overlayMounted = true
		}
	}
	if !overlayMounted {
		if mounts, ok := ctx.Src.ReadFile("/proc/mounts"); ok {
			for _, line := range strings.Split(mounts, "\n") {
				f := strings.Fields(line)
				if len(f) >= 3 && f[2] == "overlay" {
					overlayMounted = true
					break
				}
			}
		}
	}

	maxUNS := 0
	if s, ok := ctx.Src.ReadFile("/proc/sys/user/max_user_namespaces"); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
			maxUNS = n
		}
	}

	if !vulnerable || !overlayMounted || maxUNS <= 0 {
		return nil
	}
	return []findings.Finding{{
		ID:           "EW-KERN-002",
		Title:        "Kernel " + vs + " vulnerable to GameOver(lay) / CVE-2023-0386",
		Severity:     findings.SevMedium,
		Confidence:   findings.ConfLow,
		Category:     findings.CatKernel,
		Evidence:     "Kernel " + vs + " is in the affected range; overlay is mounted and max_user_namespaces=" + strconv.Itoa(maxUNS) + ".",
		WhyItMatters: "CVE-2023-0386 / CVE-2023-2640 / CVE-2023-32629 exploit OverlayFS copy-up to preserve SUID/capability xattrs across namespaces, letting an unprivileged container user gain in-container root and then reach classical escape vectors.",
		Remediation:  "Upgrade to kernel >= 6.2 (or apply the distribution's backport). As a stopgap, set user.max_user_namespaces=0 (breaks rootless containers).",
		References:   advisories.Refs("CVE-2023-0386"),
		Prerequisites: []string{
			"the host distribution has not backported the OverlayFS fix",
			"unprivileged OverlayFS mounting is permitted in a user namespace",
			"seccomp and LSM policy permit the required namespace and mount operations",
		},
	}}
}

const bpfSysctlRef = "https://www.kernel.org/doc/html/latest/admin-guide/sysctl/kernel.html#unprivileged-bpf-disabled"

// UnprivilegedBPFCheck reports the unprivileged_bpf_disabled posture
// (EW-KERN-003): 0 is a weakness, 1 is control-present (INFO).
type UnprivilegedBPFCheck struct{}

func (UnprivilegedBPFCheck) ID() string                     { return "EW-KERN-003" }
func (UnprivilegedBPFCheck) Name() string                   { return "kernel-unprivileged-bpf" }
func (UnprivilegedBPFCheck) Category() findings.Category    { return findings.CatKernel }
func (UnprivilegedBPFCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c UnprivilegedBPFCheck) Evaluate(ctx Context) []findings.Finding {
	content, ok := ctx.Src.ReadFile("/proc/sys/kernel/unprivileged_bpf_disabled")
	if !ok {
		return nil
	}
	switch strings.TrimSpace(content) {
	case "0":
		return []findings.Finding{{
			ID:           "EW-KERN-003",
			Title:        "Unprivileged eBPF available to all users",
			Severity:     findings.SevHigh,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatKernel,
			Evidence:     "/proc/sys/kernel/unprivileged_bpf_disabled = 0 — any user can load eBPF programs",
			WhyItMatters: "Unprivileged eBPF materially widens the kernel attack surface available to a container process, increasing exposure to verifier and helper vulnerabilities.",
			Remediation:  "Set kernel.unprivileged_bpf_disabled=1 (or 2 for production) via sysctl and persist it.",
			References:   []string{bpfSysctlRef},
		}}
	case "1":
		return []findings.Finding{{
			ID:           "EW-KERN-003",
			Title:        "eBPF restricted to privileged users (CAP_BPF / CAP_SYS_ADMIN)",
			Severity:     findings.SevInfo,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatKernel,
			Evidence:     "/proc/sys/kernel/unprivileged_bpf_disabled = 1 — eBPF restricted to privileged users",
			WhyItMatters: "eBPF is restricted to CAP_BPF / CAP_SYS_ADMIN. CAP_BPF in a container is still dangerous — cross-reference EW-PRIV-012.",
			Remediation:  "Consider unprivileged_bpf_disabled=2 to disable eBPF until reboot.",
			References:   []string{bpfSysctlRef},
		}}
	}
	return nil
}

// IoUringUAFCheck flags kernels in the io_uring UAF range, CVE-2023-6817 /
// CVE-2024-0582 (EW-KERN-004). Version evidence only.
type IoUringUAFCheck struct{}

func (IoUringUAFCheck) ID() string                     { return "EW-KERN-004" }
func (IoUringUAFCheck) Name() string                   { return "kernel-io-uring-uaf" }
func (IoUringUAFCheck) Category() findings.Category    { return findings.CatKernel }
func (IoUringUAFCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c IoUringUAFCheck) Evaluate(ctx Context) []findings.Finding {
	vs := kernelVersionString(ctx)
	v, ok := parseKernelVersion(vs)
	if !ok {
		return nil
	}
	// Combined vulnerable range: 6.4.0 <= kernel < 6.6.14.
	vulnerable := false
	if v.major == 6 {
		switch {
		case v.minor == 4 || v.minor == 5:
			vulnerable = true
		case v.minor == 6 && v.patch < 14:
			vulnerable = true
		}
	}
	if !vulnerable {
		return nil
	}
	return []findings.Finding{{
		ID:           "EW-KERN-004",
		Title:        "Kernel " + vs + " vulnerable to io_uring UAF (CVE-2023-6817 / CVE-2024-0582)",
		Severity:     findings.SevHigh,
		Confidence:   findings.ConfMedium,
		Category:     findings.CatKernel,
		Evidence:     "Kernel " + vs + " is in the io_uring UAF range (CVE-2023-6817 fixed in 6.6.3; CVE-2024-0582 fixed in 6.6.14).",
		WhyItMatters: "Use-after-free bugs in io_uring (6.4–6.6.13) let an unprivileged container process with io_uring access corrupt kernel memory and escalate to host root, defeating namespace and capability isolation; public PoCs exist.",
		Remediation:  "Upgrade the host kernel to >= 6.6.14 or >= 6.7. Keep Docker's default seccomp profile (it blocks io_uring); do not run with seccomp=unconfined.",
		References:   advisories.Refs("CVE-2023-6817", "CVE-2024-0582"),
		Prerequisites: []string{
			"the node distribution has not backported the io_uring fix",
			"io_uring_setup, io_uring_enter, and io_uring_register are permitted",
		},
	}}
}
