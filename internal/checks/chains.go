package checks

import (
	"strings"

	"github.com/litemars/escapewatch/internal/advisories"
	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

// capEffSet reads CapEff for the scanning task and returns the hex string, the
// capability-name set, and whether both were available.
func capEffSet(src evidence.Source) (string, map[string]bool, bool) {
	status, ok := src.ReadFile("/proc/self/status")
	if !ok {
		return "", nil, false
	}
	hexStr, ok := statusField(status, "CapEff")
	if !ok {
		return "", nil, false
	}
	return hexStr, parseCapHex(hexStr), true
}

// firstKernelThread returns the first kernel thread visible in /proc, evidence
// that the host PID namespace is shared.
func firstKernelThread(src evidence.Source) (pid, comm string, ok bool) {
	for _, p := range listPIDs(src) {
		if isKernelThread(src, p) {
			comm := "?"
			if c, ok := src.ReadFile("/proc/" + p + "/comm"); ok {
				if t := strings.TrimSpace(c); t != "" {
					comm = t
				}
			}
			return p, comm, true
		}
	}
	return "", "", false
}

// cgroupV1Mounted reports whether a cgroup v1 hierarchy is mounted.
func cgroupV1Mounted(src evidence.Source) bool {
	mounts, ok := src.ReadFile("/proc/mounts")
	if !ok {
		return false
	}
	for _, line := range strings.Split(mounts, "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[2] == "cgroup" {
			return true
		}
	}
	return false
}

// writableReleaseAgents returns writable cgroup v1 release_agent files.
func writableReleaseAgents(src evidence.Source) []string {
	var out []string
	if subdirs, ok := src.ListDir("/sys/fs/cgroup"); ok {
		for _, name := range subdirs {
			p := "/sys/fs/cgroup/" + name + "/release_agent"
			if src.Exists(p) && writable(src, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// containerdShimAbstractSocket returns the first visible containerd-shim abstract
// socket name in /proc/net/unix, if any.
func containerdShimAbstractSocket(src evidence.Source) (string, bool) {
	content, ok := src.ReadFile("/proc/net/unix")
	if !ok {
		return "", false
	}
	lines := strings.Split(content, "\n")
	if len(lines) > 0 {
		lines = lines[1:]
	}
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 8 {
			continue
		}
		name := f[7]
		if strings.HasPrefix(name, "@") && strings.Contains(name, "containerd-shim") {
			return name, true
		}
	}
	return "", false
}

// PtraceHostPIDChainCheck correlates CAP_SYS_PTRACE with host-PID visibility
// (EW-CHAIN-001): the preconditions for host process injection. It reports the
// observed combination; it never attaches to or writes any process.
type PtraceHostPIDChainCheck struct{}

func (PtraceHostPIDChainCheck) ID() string                     { return "EW-CHAIN-001" }
func (PtraceHostPIDChainCheck) Name() string                   { return "chain-ptrace-hostpid" }
func (PtraceHostPIDChainCheck) Category() findings.Category    { return findings.CatChain }
func (PtraceHostPIDChainCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c PtraceHostPIDChainCheck) Evaluate(ctx Context) []findings.Finding {
	if !ctx.Env.IsContainer {
		return nil
	}
	hexStr, caps, ok := capEffSet(ctx.Src)
	if !ok || !caps["cap_sys_ptrace"] {
		return nil
	}
	if !initialUserNS(ctx.Src) {
		return nil
	}
	pid, comm, ok := firstKernelThread(ctx.Src)
	if !ok {
		return nil
	}
	return []findings.Finding{{
		ID:           "EW-CHAIN-001",
		Title:        "CAP_SYS_PTRACE + hostPID — host process-injection candidate",
		Severity:     findings.SevCritical,
		Confidence:   findings.ConfMedium,
		Category:     findings.CatChain,
		Evidence:     "cap_sys_ptrace in CapEff (" + hexStr + ") and kernel threads visible in /proc (e.g. PID " + pid + "=[" + comm + "]) — host process-injection preconditions observed.",
		WhyItMatters: "With CAP_SYS_PTRACE and host-PID visibility, a workload can attach to a high-privilege host process and inject code, reaching host code execution when ptrace policy permits the target. Each condition is High alone; together they form a direct escape path.",
		Remediation:  "Drop CAP_SYS_PTRACE and set hostPID: false. If a debugger sidecar needs ptrace, isolate it to a dedicated pod without sensitive mounts or network.",
		References: []string{
			"https://some-natalie.dev/container-escapes-ptrace/",
			"https://www.cybereason.com/blog/container-escape-all-you-need-is-cap-capabilities",
		},
		Prerequisites: []string{
			"a writable executable mapping in a high-privilege host process",
			"ptrace/process_vm_writev permitted by seccomp, Yama, and the active LSM",
		},
	}}
}

// SysAdminCgroupV1ChainCheck correlates CAP_SYS_ADMIN with a writable cgroup v1
// release_agent (EW-CHAIN-002). Writability is access(2) metadata; nothing is
// written to any control file.
type SysAdminCgroupV1ChainCheck struct{}

func (SysAdminCgroupV1ChainCheck) ID() string                     { return "EW-CHAIN-002" }
func (SysAdminCgroupV1ChainCheck) Name() string                   { return "chain-sysadmin-cgroupv1-release-agent" }
func (SysAdminCgroupV1ChainCheck) Category() findings.Category    { return findings.CatChain }
func (SysAdminCgroupV1ChainCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c SysAdminCgroupV1ChainCheck) Evaluate(ctx Context) []findings.Finding {
	if !ctx.Env.IsContainer {
		return nil
	}
	hexStr, caps, ok := capEffSet(ctx.Src)
	if !ok || !caps["cap_sys_admin"] {
		return nil
	}
	if !initialUserNS(ctx.Src) {
		return nil
	}
	if ctx.Src.Exists("/sys/fs/cgroup/cgroup.controllers") {
		return nil // cgroup v2 has no release_agent
	}
	if !cgroupV1Mounted(ctx.Src) {
		return nil
	}
	agents := writableReleaseAgents(ctx.Src)
	if len(agents) == 0 {
		return nil
	}
	return []findings.Finding{{
		ID:           "EW-CHAIN-002",
		Title:        "CAP_SYS_ADMIN + cgroup v1 release_agent — escape candidate",
		Severity:     findings.SevCritical,
		Confidence:   findings.ConfMedium,
		Category:     findings.CatChain,
		Evidence:     "cap_sys_admin in CapEff (" + hexStr + "), cgroup v1 mounted, writable release_agent at " + strings.Join(agents, ", ") + " — major cgroup-escape preconditions observed.",
		WhyItMatters: "CAP_SYS_ADMIN plus a writable cgroup v1 release_agent is a well-known one-step escape: the kernel runs the release_agent program as root in the host's initial namespace when a controlled child cgroup empties.",
		Remediation:  "Do not grant CAP_SYS_ADMIN to workloads. Migrate to cgroup v2 (no release_agent); as an interim measure mount /sys/fs/cgroup read-only.",
		References: []string{
			"https://www.aquasec.com/blog/new-linux-kernel-vulnerability-escaping-containers-by-abusing-cgroups/",
			trailOfBits,
		},
		Prerequisites: []string{
			"a host-visible executable path for the release_agent command",
			"ability to create and release a child cgroup in the writable hierarchy",
		},
	}}
}

// HostNetworkRootAbstractSocketChainCheck correlates host networking + UID 0 with
// a visible containerd-shim abstract socket (EW-CHAIN-003 / CVE-2020-15257). It
// observes the socket only; it never connects or issues a command.
type HostNetworkRootAbstractSocketChainCheck struct{}

func (HostNetworkRootAbstractSocketChainCheck) ID() string { return "EW-CHAIN-003" }
func (HostNetworkRootAbstractSocketChainCheck) Name() string {
	return "chain-hostnet-root-abstract-socket"
}
func (HostNetworkRootAbstractSocketChainCheck) Category() findings.Category { return findings.CatChain }
func (HostNetworkRootAbstractSocketChainCheck) Access() evidence.AccessProfile {
	return evidence.LocalOnly
}

func (c HostNetworkRootAbstractSocketChainCheck) Evaluate(ctx Context) []findings.Finding {
	if !ctx.Env.IsContainer {
		return nil
	}
	if !runningAsRoot(ctx.Src) {
		return nil
	}
	if !initialUserNS(ctx.Src) {
		return nil
	}
	sock, ok := containerdShimAbstractSocket(ctx.Src)
	if !ok {
		return nil
	}
	return []findings.Finding{{
		ID:           "EW-CHAIN-003",
		Title:        "hostNetwork + UID 0 — possible legacy shim escape chain",
		Severity:     findings.SevCritical,
		Confidence:   findings.ConfMedium,
		Category:     findings.CatChain,
		Evidence:     "Running as host-mapped UID 0 and containerd-shim abstract socket '" + sock + "' is visible in this task's network namespace — legacy-shim escape preconditions observed; no command was issued.",
		WhyItMatters: "Sharing the root network namespace as UID 0 exposes the containerd-shim API abstract socket. On an affected legacy shim, a workload can drive the runtime over TTRPC to launch a privileged container with the host root filesystem, achieving full host compromise without a kernel exploit (CVE-2020-15257).",
		Remediation:  "Upgrade containerd to >= 1.3.9 / 1.4.3, set hostNetwork: false, and do not run workloads as UID 0.",
		References:   advisories.Refs("CVE-2020-15257"),
	}}
}
