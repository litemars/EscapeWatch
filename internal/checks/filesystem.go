package checks

import (
	"strings"

	"github.com/litemars/escapewatch/internal/advisories"
	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

// sensitiveHostMount is one host path that should not be exposed to a workload.
type sensitiveHostMount struct {
	path string
	desc string
}

// sensitiveHostMounts is ordered (insertion order matters for determinism and
// for the "/" special case) and mirrors SENSITIVE_HOST_MOUNTS in the reference.
var sensitiveHostMounts = []sensitiveHostMount{
	{"/", "Full host root filesystem"},
	{"/etc", "Host configuration files"},
	{"/proc", "Host process information"},
	{"/sys", "Host sysfs"},
	{"/var/run/docker.sock", "Docker runtime socket"},
	{"/run/docker.sock", "Docker runtime socket"},
	{"/var/run/containerd", "containerd runtime directory"},
	{"/run/containerd", "containerd runtime directory"},
	{"/var/lib/docker", "Docker data directory"},
	{"/var/lib/kubelet", "Kubelet data directory"},
	{"/var/log", "Host log directory"},
	{"/root", "Root home directory"},
	{"/home", "User home directories"},
}

// expectedSingleFileMounts are DNS/hostname plumbing every runtime bind-mounts;
// they must not be flagged as "host /etc mounted".
var expectedSingleFileMounts = map[string]bool{
	"/etc/hosts":           true,
	"/etc/hostname":        true,
	"/etc/resolv.conf":     true,
	"/dev/termination-log": true,
}

const trailOfBits = "https://blog.trailofbits.com/2019/07/19/understanding-docker-container-escapes/"
const unit42 = "https://unit42.paloaltonetworks.com/container-escape-techniques/"

// SensitiveMountsCheck reports host root and sensitive host-path bind mounts
// (EW-FS-002, EW-FS-003), distinguishing real host binds from runtime plumbing
// and kernel masks via /proc/1/mountinfo source roots. Metadata only.
type SensitiveMountsCheck struct{}

func (SensitiveMountsCheck) ID() string                     { return "EW-FS-003" }
func (SensitiveMountsCheck) Name() string                   { return "sensitive-mounts" }
func (SensitiveMountsCheck) Category() findings.Category    { return findings.CatFilesystem }
func (SensitiveMountsCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c SensitiveMountsCheck) Evaluate(ctx Context) []findings.Finding {
	mountsText, ok := ctx.Src.ReadFile("/proc/mounts")
	if !ok || strings.TrimSpace(mountsText) == "" {
		return nil
	}
	mounts := parseMounts(mountsText)

	// Index per-mountpoint source roots from mountinfo so a real host bind is
	// distinguishable from a container mask or single-file plumbing.
	sourceRoots := map[string]string{}
	if info, ok := ctx.Src.ReadFile("/proc/1/mountinfo"); ok {
		for _, line := range strings.Split(info, "\n") {
			f := strings.Fields(line)
			if len(f) < 5 {
				continue
			}
			sourceRoots[f[4]] = f[3]
		}
	}

	reported := map[string]bool{}
	var out []findings.Finding

	for _, m := range mounts {
		mp := m.mountpoint
		if expectedSingleFileMounts[mp] {
			continue
		}
		if strings.HasPrefix(mp, "/proc/") || strings.HasPrefix(mp, "/sys/") {
			continue
		}
		if mp == "/proc" && m.fstype == "proc" {
			continue
		}
		if mp == "/sys" && (m.fstype == "sysfs" || m.fstype == "tmpfs") {
			continue
		}
		if mp == "/dev" && (m.fstype == "tmpfs" || m.fstype == "devtmpfs") {
			continue
		}

		for _, s := range sensitiveHostMounts {
			if s.path == "/" {
				if strings.HasPrefix(m.device, "/dev/") && mp == "/hostfs" {
					out = append(out, findings.Finding{
						ID:           "EW-FS-002",
						Title:        "Host root filesystem mounted",
						Severity:     findings.SevCritical,
						Confidence:   findings.ConfHigh,
						Category:     findings.CatFilesystem,
						Evidence:     "Device " + m.device + " mounted at " + mp,
						WhyItMatters: "Exposing the whole host filesystem lets a workload read host secrets and modify host binaries, collapsing the container-to-host boundary.",
						Remediation:  "Remove the host root mount; expose only the specific subpaths a workload needs, read-only.",
					})
				}
				continue
			}

			srcRoot := sourceRoots[mp]
			if srcRoot == "" || !isPathOrSubpath(srcRoot, s.path) {
				continue
			}
			if reported[s.path] {
				continue
			}
			reported[s.path] = true

			isWritable := hasOpt(m.options, "rw")
			sev := findings.SevMedium
			ro := "read-only"
			if isWritable {
				sev = findings.SevHigh
				ro = "writable"
			}
			out = append(out, findings.Finding{
				ID:           "EW-FS-003",
				Title:        "Sensitive host path mounted: " + s.path,
				Severity:     sev,
				Confidence:   findings.ConfMedium,
				Category:     findings.CatFilesystem,
				Evidence:     "Mount: " + m.device + ":" + srcRoot + " -> " + mp + " (" + ro + ")",
				WhyItMatters: s.desc + " is exposed to the workload, widening what it can read or change on the host.",
				Remediation:  "Remove the mount for " + s.path + " or make it read-only and least-privilege.",
			})
			break
		}
	}
	return out
}

// ReadOnlyRootfsCheck reports a writable container root filesystem (EW-FS-006).
type ReadOnlyRootfsCheck struct{}

func (ReadOnlyRootfsCheck) ID() string                     { return "EW-FS-006" }
func (ReadOnlyRootfsCheck) Name() string                   { return "read-only-rootfs" }
func (ReadOnlyRootfsCheck) Category() findings.Category    { return findings.CatFilesystem }
func (ReadOnlyRootfsCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c ReadOnlyRootfsCheck) Evaluate(ctx Context) []findings.Finding {
	mountsText, ok := ctx.Src.ReadFile("/proc/mounts")
	if !ok {
		return nil
	}
	for _, line := range strings.Split(mountsText, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[1] != "/" {
			continue
		}
		if hasOpt(f[3], "rw") {
			return []findings.Finding{{
				ID:           "EW-FS-006",
				Title:        "Root filesystem is writable",
				Severity:     findings.SevLow,
				Confidence:   findings.ConfHigh,
				Category:     findings.CatFilesystem,
				Evidence:     "Root mount options: " + f[3],
				WhyItMatters: "A writable root filesystem lets an attacker modify binaries and persist changes inside the container.",
				Remediation:  "Run the container with a read-only root filesystem (--read-only / readOnlyRootFilesystem).",
				References:   []string{"https://docs.docker.com/engine/reference/run/#read-only"},
			}}
		}
		break
	}
	return nil
}

// cgroupDirs are the controller mounts whose writability EW-FS-004 inspects.
var cgroupDirs = []string{
	"/sys/fs/cgroup",
	"/sys/fs/cgroup/memory",
	"/sys/fs/cgroup/cpu",
	"/sys/fs/cgroup/pids",
}

// WritableCgroupCheck reports writable cgroup paths (EW-FS-004). Writability is
// an access(2) metadata check; it never writes a control file.
type WritableCgroupCheck struct{}

func (WritableCgroupCheck) ID() string                     { return "EW-FS-004" }
func (WritableCgroupCheck) Name() string                   { return "writable-cgroup" }
func (WritableCgroupCheck) Category() findings.Category    { return findings.CatFilesystem }
func (WritableCgroupCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c WritableCgroupCheck) Evaluate(ctx Context) []findings.Finding {
	var writablePaths []string
	for _, d := range cgroupDirs {
		if ctx.Src.Exists(d) && writable(ctx.Src, d) {
			writablePaths = append(writablePaths, d)
		}
	}
	if len(writablePaths) == 0 {
		return nil
	}
	isV2 := ctx.Src.Exists("/sys/fs/cgroup/cgroup.controllers")
	sev := findings.SevHigh
	if isV2 {
		sev = findings.SevMedium
	}
	return []findings.Finding{{
		ID:           "EW-FS-004",
		Title:        "Writable cgroup paths detected",
		Severity:     sev,
		Confidence:   findings.ConfHigh,
		Category:     findings.CatFilesystem,
		Evidence:     "Writable cgroup paths: " + strings.Join(writablePaths, ", "),
		WhyItMatters: "Writable cgroup paths expose host resource-control state. The release_agent escape applies to cgroup v1; a delegated cgroup v2 subtree needs controller-specific analysis.",
		Remediation:  "Mount the cgroup filesystem read-only inside the container.",
		References:   []string{trailOfBits},
		Prerequisites: []string{
			"a dangerous writable controller or host-scoped cgroup object",
			"the capability and namespace context required by that controller",
		},
	}}
}

// dangerousProcSys are /proc/sys entries whose writability is a host-code vector.
var dangerousProcSys = []string{
	"/proc/sys/kernel/core_pattern",
	"/proc/sys/kernel/modprobe",
	"/proc/sysrq-trigger",
	"/proc/sys/vm/panic_on_oom",
}

// dangerousSysctlValue is a sysctl whose unsafe value weakens the host.
type dangerousSysctlValue struct {
	path         string
	description  string
	dangerousVal string
	severity     findings.Severity
	attack       string
}

var dangerousSysctlValues = []dangerousSysctlValue{
	{
		path:         "/proc/sys/kernel/unprivileged_bpf_disabled",
		description:  "Controls whether unprivileged users can load eBPF programs",
		dangerousVal: "0",
		severity:     findings.SevHigh,
		attack:       "Unprivileged eBPF widens the kernel attack surface, allowing kprobe-based inspection of host processes and exploitation of kernel bugs.",
	},
	{
		path:         "/proc/sys/kernel/perf_event_paranoid",
		description:  "Controls access to kernel perf counters",
		dangerousVal: "-1",
		severity:     findings.SevMedium,
		attack:       "Permissive perf_event access grants unprivileged use of hardware performance counters, enabling Spectre-class cross-process side channels.",
	},
	{
		path:         "/proc/sys/kernel/kptr_restrict",
		description:  "Controls kernel pointer exposure in /proc",
		dangerousVal: "0",
		severity:     findings.SevMedium,
		attack:       "Exposed kernel pointers defeat KASLR and supply gadget addresses useful for kernel exploitation.",
	},
}

// ProcSysWriteCheck reports writable dangerous /proc/sys entries (EW-FS-005) and
// unsafe sysctl values (EW-FS-012). Values are read; nothing is written.
type ProcSysWriteCheck struct{}

func (ProcSysWriteCheck) ID() string                     { return "EW-FS-005" }
func (ProcSysWriteCheck) Name() string                   { return "writable-proc-sys" }
func (ProcSysWriteCheck) Category() findings.Category    { return findings.CatFilesystem }
func (ProcSysWriteCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c ProcSysWriteCheck) Evaluate(ctx Context) []findings.Finding {
	var out []findings.Finding

	var writableEntries []string
	for _, p := range dangerousProcSys {
		if ctx.Src.Exists(p) && writable(ctx.Src, p) {
			writableEntries = append(writableEntries, p)
		}
	}
	if len(writableEntries) > 0 {
		out = append(out, findings.Finding{
			ID:           "EW-FS-005",
			Title:        "Writable dangerous /proc/sys entries",
			Severity:     findings.SevHigh,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatFilesystem,
			Evidence:     "Writable entries: " + strings.Join(writableEntries, ", "),
			WhyItMatters: "A writable core_pattern or modprobe path can be turned into arbitrary code execution in the host kernel context.",
			Remediation:  "Ensure /proc/sys is mounted read-only (the default in modern runtimes).",
		})
	}

	for _, e := range dangerousSysctlValues {
		content, ok := ctx.Src.ReadFile(e.path)
		if !ok {
			continue
		}
		cur := strings.TrimSpace(content)
		if cur != e.dangerousVal {
			continue
		}
		out = append(out, findings.Finding{
			ID:           "EW-FS-012",
			Title:        "Unsafe sysctl value: " + e.path + " = " + cur,
			Severity:     e.severity,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatFilesystem,
			Evidence:     e.path + " = " + cur + " (" + e.description + ")",
			WhyItMatters: e.attack,
			Remediation:  "Set a safer value for " + e.path + " via sysctl and persist it in /etc/sysctl.conf.",
			References:   []string{"https://www.kernel.org/doc/html/latest/admin-guide/sysctl/kernel.html"},
		})
	}
	return out
}

// suspiciousDevicePrefixes are block-device sources that should not back a
// whole-filesystem mount inside a workload.
var suspiciousDevicePrefixes = []string{
	"/dev/sd", "/dev/vd", "/dev/xvd",
	"/dev/dm-", "/dev/nvme", "/dev/md",
	"/dev/mem", "/dev/kmem", "/dev/mapper/",
}

var deviceExpectedMountpoints = map[string]bool{
	"/":                    true,
	"/etc/hosts":           true,
	"/etc/hostname":        true,
	"/etc/resolv.conf":     true,
	"/dev/termination-log": true,
}

// DeviceMountsCheck reports suspicious whole-disk block-device mounts (EW-FS-007)
// read from /proc/1/mountinfo so single-file binds are not false positives.
type DeviceMountsCheck struct{}

func (DeviceMountsCheck) ID() string                     { return "EW-FS-007" }
func (DeviceMountsCheck) Name() string                   { return "device-mounts" }
func (DeviceMountsCheck) Category() findings.Category    { return findings.CatFilesystem }
func (DeviceMountsCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c DeviceMountsCheck) Evaluate(ctx Context) []findings.Finding {
	info, ok := ctx.Src.ReadFile("/proc/1/mountinfo")
	if !ok {
		return nil
	}
	var out []findings.Finding
	for _, line := range strings.Split(info, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		sep := indexOf(f, "-")
		if sep < 0 || sep+2 >= len(f) {
			continue
		}
		sourceRoot := f[3]
		mountpoint := f[4]
		source := f[sep+2]
		if sourceRoot != "/" {
			continue
		}
		if deviceExpectedMountpoints[mountpoint] {
			continue
		}
		if !hasAnyPrefix(source, suspiciousDevicePrefixes) {
			continue
		}
		out = append(out, findings.Finding{
			ID:           "EW-FS-007",
			Title:        "Block device mounted: " + source,
			Severity:     findings.SevHigh,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatFilesystem,
			Evidence:     "Device " + source + " mounted at " + mountpoint + " (whole-fs)",
			WhyItMatters: "Direct block-device access lets a workload read and write the host filesystem, bypassing every mount restriction.",
			Remediation:  "Remove block-device mounts from the container.",
		})
	}
	return out
}

// CgroupReleaseAgentCheck reports the cgroup v1 release_agent escape surface
// (EW-FS-008), or confirms cgroup v2 removes it (INFO / control-present).
type CgroupReleaseAgentCheck struct{}

func (CgroupReleaseAgentCheck) ID() string                     { return "EW-FS-008" }
func (CgroupReleaseAgentCheck) Name() string                   { return "cgroup-v1-release-agent" }
func (CgroupReleaseAgentCheck) Category() findings.Category    { return findings.CatFilesystem }
func (CgroupReleaseAgentCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c CgroupReleaseAgentCheck) Evaluate(ctx Context) []findings.Finding {
	if ctx.Src.Exists("/sys/fs/cgroup/cgroup.controllers") {
		return []findings.Finding{{
			ID:           "EW-FS-008",
			Title:        "cgroup v2 in use — release_agent vector not applicable",
			Severity:     findings.SevInfo,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatFilesystem,
			Evidence:     "Detected /sys/fs/cgroup/cgroup.controllers (cgroup v2 unified hierarchy)",
			WhyItMatters: "cgroup v2 does not support the release_agent escape path.",
			Remediation:  "No action required — cgroup v2 eliminates this attack vector.",
			References:   []string{"https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html"},
		}}
	}

	// Enumerate /sys/fs/cgroup/<controller>/release_agent (the glob equivalent).
	var present, writablePaths []string
	if subdirs, ok := ctx.Src.ListDir("/sys/fs/cgroup"); ok {
		for _, name := range subdirs {
			p := "/sys/fs/cgroup/" + name + "/release_agent"
			if !ctx.Src.Exists(p) {
				continue
			}
			present = append(present, p)
			if writable(ctx.Src, p) {
				writablePaths = append(writablePaths, p)
			}
		}
	}

	if len(writablePaths) > 0 {
		return []findings.Finding{{
			ID:           "EW-FS-008",
			Title:        "Writable cgroup v1 release_agent detected",
			Severity:     findings.SevHigh,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatFilesystem,
			Evidence:     "Writable release_agent files: " + strings.Join(writablePaths, ", "),
			WhyItMatters: "A writable cgroup v1 release_agent names a program the kernel runs as root in the host's namespaces when a controllable cgroup empties — bypassing container isolation (CVE-2022-0492).",
			Remediation:  "Mount the cgroup filesystem read-only, migrate to cgroup v2, or block cgroup writes with seccomp/AppArmor.",
			References:   append([]string{trailOfBits}, advisories.Refs("CVE-2022-0492")...),
			Prerequisites: []string{
				"ability to create/control a child cgroup and trigger release",
				"a host-visible executable path",
			},
		}}
	}
	if len(present) > 0 {
		return []findings.Finding{{
			ID:           "EW-FS-008",
			Title:        "Cgroup v1 release_agent present (read-only)",
			Severity:     findings.SevLow,
			Confidence:   findings.ConfMedium,
			Category:     findings.CatFilesystem,
			Evidence:     "Release agent files found: " + strings.Join(present, ", "),
			WhyItMatters: "cgroup v1 release_agent is present. If write access to cgroup paths is gained through another weakness, this becomes a critical escape vector.",
			Remediation:  "Migrate to cgroup v2 to remove this attack surface entirely.",
			References:   []string{trailOfBits},
		}}
	}
	return nil
}

// nonBindFstypes are kernel/virtual filesystems that are not host bind mounts.
var nonBindFstypes = map[string]bool{
	"proc": true, "sysfs": true, "cgroup": true, "cgroup2": true, "devpts": true,
	"mqueue": true, "tmpfs": true, "overlay": true, "fuse.overlayfs": true,
	"ramfs": true, "squashfs": true, "binfmt_misc": true, "fusectl": true,
	"pstore": true, "tracefs": true, "debugfs": true, "configfs": true,
	"securityfs": true, "selinuxfs": true, "bpf": true, "rpc_pipefs": true,
	"nsfs": true, "autofs": true,
}

var bindExpectedContainerPaths = map[string]bool{
	"/": true, "/proc": true, "/sys": true, "/dev": true, "/dev/pts": true,
	"/dev/mqueue": true, "/dev/shm": true, "/dev/console": true,
	"/etc/hostname": true, "/etc/hosts": true, "/etc/resolv.conf": true,
	"/dev/termination-log": true,
}

var bindExpectedPrefixes = []string{"/proc/", "/sys/", "/dev/", "/run/secrets/"}

// WritableHostBindMountCheck reports writable host bind-mounts that enable
// SUID-root binary planting (EW-FS-010). Writability is an access(2) metadata
// check. Severity depends on whether container UID 0 maps to host UID 0.
type WritableHostBindMountCheck struct{}

func (WritableHostBindMountCheck) ID() string                     { return "EW-FS-010" }
func (WritableHostBindMountCheck) Name() string                   { return "writable-host-bind-mount" }
func (WritableHostBindMountCheck) Category() findings.Category    { return findings.CatFilesystem }
func (WritableHostBindMountCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c WritableHostBindMountCheck) Evaluate(ctx Context) []findings.Finding {
	info, ok := ctx.Src.ReadFile("/proc/1/mountinfo")
	if !ok {
		return nil
	}
	type cand struct{ mp, srcRoot, fstype string }
	var candidates []cand
	for _, line := range strings.Split(info, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		sep := indexOf(f, "-")
		if sep < 6 || sep+2 >= len(f) {
			continue
		}
		sourceRoot := f[3]
		mountpoint := f[4]
		options := f[5]
		fstype := f[sep+1]

		if nonBindFstypes[fstype] {
			continue
		}
		if bindExpectedContainerPaths[mountpoint] {
			continue
		}
		if hasAnyPrefix(mountpoint, bindExpectedPrefixes) {
			continue
		}
		if !hasOpt(options, "rw") {
			continue
		}
		if hasOpt(options, "nosuid") {
			continue
		}
		if sourceRoot == "/" {
			continue
		}
		if !writable(ctx.Src, mountpoint) {
			continue
		}
		candidates = append(candidates, cand{mountpoint, sourceRoot, fstype})
	}
	if len(candidates) == 0 {
		return nil
	}

	asRoot := runningAsRoot(ctx.Src)
	hostRootNS := initialUserNS(ctx.Src)

	var sev findings.Severity
	var posture string
	switch {
	case asRoot && hostRootNS:
		sev = findings.SevHigh
		posture = "container UID 0 maps to host UID 0 — files created here can be owned by host root"
	case asRoot:
		sev = findings.SevLow
		posture = "container is root but host-root identity was not confirmed; user-namespace remapping normally prevents host-root SUID ownership"
	default:
		sev = findings.SevLow
		posture = "container is non-root — SUID-planting is not directly possible today, but any escalation to UID 0 in the container would unlock it"
	}

	shown := make([]string, 0, 5)
	for i, c := range candidates {
		if i >= 5 {
			break
		}
		shown = append(shown, c.mp+" (src_root="+c.srcRoot+", fstype="+c.fstype+")")
	}
	evidence := strings.Join(shown, "; ")
	if len(candidates) > 5 {
		evidence += " (+more)"
	}
	evidence += "; " + posture

	return []findings.Finding{{
		ID:           "EW-FS-010",
		Title:        "Writable host bind-mount — SUID-planting vector",
		Severity:     sev,
		Confidence:   findings.ConfMedium,
		Category:     findings.CatFilesystem,
		Evidence:     evidence,
		WhyItMatters: "A writable directory shared with the host lets a container-root attacker plant a SUID-root binary that grants host UID 0 when a host user runs it — no kernel exploit required.",
		Remediation:  "Mount shared host directories nosuid (ideally noexec) and run the workload as a non-root user with a user-namespace mapping.",
		References:   []string{unit42, "https://man7.org/linux/man-pages/man8/mount.8.html"},
	}}
}

// indexOf returns the index of want in s, or -1.
func indexOf(s []string, want string) int {
	for i, v := range s {
		if v == want {
			return i
		}
	}
	return -1
}

// hasAnyPrefix reports whether s starts with any of prefixes.
func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
