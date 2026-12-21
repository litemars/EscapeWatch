package checks

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

// capNames is the ordered Linux capability table; bit i corresponds to the i-th
// name. Matches the Python reference order.
var capNames = []string{
	"cap_chown", "cap_dac_override", "cap_dac_read_search", "cap_fowner",
	"cap_fsetid", "cap_kill", "cap_setgid", "cap_setuid",
	"cap_setpcap", "cap_linux_immutable", "cap_net_bind_service", "cap_net_broadcast",
	"cap_net_admin", "cap_net_raw", "cap_ipc_lock", "cap_ipc_owner",
	"cap_sys_module", "cap_sys_rawio", "cap_sys_chroot", "cap_sys_ptrace",
	"cap_sys_pacct", "cap_sys_admin", "cap_sys_boot", "cap_sys_nice",
	"cap_sys_resource", "cap_sys_time", "cap_sys_tty_config", "cap_mknod",
	"cap_lease", "cap_audit_write", "cap_audit_control", "cap_setfcap",
	"cap_mac_override", "cap_mac_admin", "cap_syslog", "cap_wake_alarm",
	"cap_block_suspend", "cap_audit_read", "cap_perfmon", "cap_bpf",
	"cap_checkpoint_restore",
}

var dangerousCaps = map[string]bool{
	"cap_sys_admin": true, "cap_sys_ptrace": true, "cap_sys_module": true,
	"cap_sys_rawio": true, "cap_net_admin": true, "cap_net_raw": true,
	"cap_dac_override": true, "cap_dac_read_search": true, "cap_fowner": true,
	"cap_setuid": true, "cap_setgid": true, "cap_sys_chroot": true,
	"cap_mknod": true, "cap_sys_boot": true, "cap_syslog": true,
	"cap_bpf": true, "cap_perfmon": true,
}

var criticalCaps = map[string]bool{
	"cap_sys_admin": true, "cap_sys_module": true, "cap_sys_rawio": true,
	"cap_sys_ptrace": true, "cap_dac_read_search": true, "cap_bpf": true,
}

const capRef = "https://man7.org/linux/man-pages/man7/capabilities.7.html"

func statusField(status, name string) (string, bool) {
	for _, line := range strings.Split(status, "\n") {
		if strings.HasPrefix(line, name+":") {
			return strings.TrimSpace(strings.TrimPrefix(line, name+":")), true
		}
	}
	return "", false
}

func parseCapHex(hexStr string) map[string]bool {
	v, err := strconv.ParseUint(strings.TrimSpace(hexStr), 16, 64)
	if err != nil {
		return map[string]bool{}
	}
	out := map[string]bool{}
	for i, n := range capNames {
		if v&(uint64(1)<<uint(i)) != 0 {
			out[n] = true
		}
	}
	return out
}

func capLastCap(src evidence.Source) int {
	if s, ok := src.ReadFile("/proc/sys/kernel/cap_last_cap"); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
			return n
		}
	}
	return 40
}

// initialUserNS reports whether the current task's UID 0 confidently maps to
// host UID 0 (the initial user namespace). Unknown => false, matching the
// Python `_in_initial_user_namespace() is True` semantics.
func initialUserNS(src evidence.Source) bool {
	m, ok := src.ReadFile("/proc/self/uid_map")
	if !ok {
		return false
	}
	for _, line := range strings.Split(m, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[0] != "0" {
			continue
		}
		if f[2] == "0" {
			continue
		}
		return f[1] == "0"
	}
	return false
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// CapabilitiesCheck inspects CapEff and flags privileged-like capability sets.
type CapabilitiesCheck struct{}

func (CapabilitiesCheck) ID() string                     { return "EW-PRIV-001" }
func (CapabilitiesCheck) Name() string                   { return "privileged-container" }
func (CapabilitiesCheck) Category() findings.Category    { return findings.CatPrivileges }
func (CapabilitiesCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c CapabilitiesCheck) Evaluate(ctx Context) []findings.Finding {
	status, ok := ctx.Src.ReadFile("/proc/self/status")
	if !ok {
		return nil
	}
	hexStr, ok := statusField(status, "CapEff")
	if !ok {
		return nil
	}
	effVal, err := strconv.ParseUint(hexStr, 16, 64)
	if err != nil {
		return nil
	}
	caps := parseCapHex(hexStr)
	hostScope := initialUserNS(ctx.Src)

	var out []findings.Finding

	lastCap := capLastCap(ctx.Src)
	var allBits uint64
	if lastCap >= 63 {
		allBits = ^uint64(0)
	} else {
		allBits = (uint64(1) << uint(lastCap+1)) - 1
	}

	if effVal&allBits == allBits {
		sev := findings.SevMedium
		if hostScope {
			sev = findings.SevHigh
		}
		out = append(out, findings.Finding{
			ID:           "EW-PRIV-001",
			Title:        "All Linux capabilities enabled (privileged-like configuration)",
			Severity:     sev,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatPrivileges,
			Evidence:     fmt.Sprintf("CapEff=%s (all capabilities)", hexStr),
			WhyItMatters: "All capabilities remove a major isolation layer, but do not by themselves prove that host devices, writable cgroups, or an unconfined LSM profile are available.",
			Remediation:  "Remove the --privileged flag. Grant only the specific capabilities needed with --cap-add.",
			Prerequisites: []string{
				"host device, runtime socket, writable kernel interface, or vulnerable syscall",
				"capabilities valid in the host user namespace",
			},
			References: []string{"https://docs.docker.com/engine/reference/run/#runtime-privilege-and-linux-capabilities"},
		})
	} else {
		dangerous := map[string]bool{}
		for name := range caps {
			if dangerousCaps[name] && name != "cap_dac_read_search" && name != "cap_bpf" {
				dangerous[name] = true
			}
		}
		critical := map[string]bool{}
		nonCritical := map[string]bool{}
		for name := range dangerous {
			if criticalCaps[name] {
				critical[name] = true
			} else {
				nonCritical[name] = true
			}
		}
		if len(critical) > 0 {
			sev := findings.SevMedium
			if hostScope {
				sev = findings.SevHigh
			}
			out = append(out, findings.Finding{
				ID:           "EW-PRIV-002",
				Title:        "Critical Linux capabilities granted",
				Severity:     sev,
				Confidence:   findings.ConfHigh,
				Category:     findings.CatPrivileges,
				Evidence:     "Critical caps: " + strings.Join(sortedKeys(critical), ", "),
				WhyItMatters: "These capabilities can enable container escape or host compromise.",
				Remediation:  "Drop unnecessary capabilities with --cap-drop ALL --cap-add <needed>.",
				References:   []string{capRef},
			})
		}
		if len(nonCritical) > 0 {
			out = append(out, findings.Finding{
				ID:           "EW-PRIV-003",
				Title:        "Dangerous Linux capabilities granted",
				Severity:     findings.SevMedium,
				Confidence:   findings.ConfHigh,
				Category:     findings.CatPrivileges,
				Evidence:     "Dangerous caps: " + strings.Join(sortedKeys(nonCritical), ", "),
				WhyItMatters: "These capabilities expand the container's attack surface beyond the default set.",
				Remediation:  "Drop unnecessary capabilities with --cap-drop.",
				References:   []string{capRef},
			})
		}
	}

	if caps["cap_dac_read_search"] {
		out = append(out, findings.Finding{
			ID:           "EW-PRIV-011",
			Title:        "CAP_DAC_READ_SEARCH — Shocker open_by_handle_at escape vector",
			Severity:     findings.SevHigh,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatPrivileges,
			Evidence:     fmt.Sprintf("cap_dac_read_search in CapEff (%s)", hexStr),
			WhyItMatters: "CAP_DAC_READ_SEARCH bypasses file read and directory search checks across mount namespaces. With open_by_handle_at(2) (the Shocker technique) it can read host files by handle without traversing the container's mount namespace, given a host-backed mount and a discoverable file handle.",
			Remediation:  "Drop CAP_DAC_READ_SEARCH and block open_by_handle_at via seccomp. Never grant it to untrusted workloads.",
			Prerequisites: []string{
				"a file descriptor for the relevant host-backed mount",
				"a valid/discoverable file handle",
				"open_by_handle_at permitted by seccomp and LSM",
			},
			References: []string{"https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html"},
		})
	}
	if caps["cap_bpf"] {
		out = append(out, findings.Finding{
			ID:           "EW-PRIV-012",
			Title:        "CAP_BPF — eBPF verifier bug container escape vector",
			Severity:     findings.SevHigh,
			Confidence:   findings.ConfMedium,
			Category:     findings.CatPrivileges,
			Evidence:     fmt.Sprintf("cap_bpf in CapEff (%s)", hexStr),
			WhyItMatters: "CAP_BPF grants loading eBPF programs without CAP_SYS_ADMIN. The eBPF verifier has a history of bugs enabling kernel code execution from CAP_BPF alone, and it permits socket-filter interception of host traffic.",
			Remediation:  "Drop CAP_BPF unless strictly required. Block bpf() via seccomp and set kernel.unprivileged_bpf_disabled=2 on the host.",
			Prerequisites: []string{
				"a vulnerable eBPF verifier path or an unsafe attachment context",
				"the required BPF program type and helper are permitted",
				"bpf() is not blocked by seccomp or LSM",
			},
			References: []string{"https://www.kernel.org/doc/html/latest/admin-guide/sysctl/kernel.html#unprivileged-bpf-disabled"},
		})
	}
	return out
}

// NoNewPrivsCheck reports a missing no_new_privs flag.
type NoNewPrivsCheck struct{}

func (NoNewPrivsCheck) ID() string                     { return "EW-PRIV-009" }
func (NoNewPrivsCheck) Name() string                   { return "no-new-privileges" }
func (NoNewPrivsCheck) Category() findings.Category    { return findings.CatPrivileges }
func (NoNewPrivsCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c NoNewPrivsCheck) Evaluate(ctx Context) []findings.Finding {
	status, ok := ctx.Src.ReadFile("/proc/self/status")
	if !ok {
		return nil
	}
	if v, ok := statusField(status, "NoNewPrivs"); ok && v == "0" {
		return []findings.Finding{{
			ID:           "EW-PRIV-009",
			Title:        "no_new_privs not set",
			Severity:     findings.SevLow,
			Confidence:   findings.ConfMedium,
			Category:     findings.CatPrivileges,
			Evidence:     "NoNewPrivs: 0",
			WhyItMatters: "Without no_new_privs, processes can gain privileges through setuid binaries or capability-aware programs.",
			Remediation:  "Set --security-opt no-new-privileges:true (Docker) or allowPrivilegeEscalation: false (Kubernetes).",
			References:   []string{"https://docs.docker.com/engine/reference/run/#security-configuration"},
		}}
	}
	return nil
}

// RootUserCheck reports running as UID 0 inside the container.
type RootUserCheck struct{}

func (RootUserCheck) ID() string                     { return "EW-PRIV-008" }
func (RootUserCheck) Name() string                   { return "root-user" }
func (RootUserCheck) Category() findings.Category    { return findings.CatPrivileges }
func (RootUserCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c RootUserCheck) Evaluate(ctx Context) []findings.Finding {
	status, ok := ctx.Src.ReadFile("/proc/self/status")
	if !ok {
		return nil
	}
	uidField, ok := statusField(status, "Uid")
	if !ok {
		return nil
	}
	uidParts := strings.Fields(uidField)
	if len(uidParts) == 0 || uidParts[0] != "0" {
		return nil
	}
	gid := "0"
	if g, ok := statusField(status, "Gid"); ok {
		if gf := strings.Fields(g); len(gf) > 0 {
			gid = gf[0]
		}
	}
	sev := findings.SevMedium
	if ctx.Env.IsRootless {
		sev = findings.SevLow
	}
	return []findings.Finding{{
		ID:           "EW-PRIV-008",
		Title:        "Running as root (UID 0)",
		Severity:     sev,
		Confidence:   findings.ConfHigh,
		Category:     findings.CatPrivileges,
		Evidence:     fmt.Sprintf("UID=%s, GID=%s", uidParts[0], gid),
		WhyItMatters: "Running as root inside a container increases the impact of any escape: without user namespaces, container root is host root.",
		Remediation:  "Add a USER directive to the Dockerfile, or set runAsNonRoot: true in Kubernetes.",
		References:   []string{"https://docs.docker.com/develop/develop-images/dockerfile_best-practices/#user"},
	}}
}

// AppArmorCheck reports an unconfined AppArmor profile.
type AppArmorCheck struct{}

func (AppArmorCheck) ID() string                     { return "EW-PRIV-006" }
func (AppArmorCheck) Name() string                   { return "apparmor-profile" }
func (AppArmorCheck) Category() findings.Category    { return findings.CatPrivileges }
func (AppArmorCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c AppArmorCheck) Evaluate(ctx Context) []findings.Finding {
	content, ok := ctx.Src.ReadFile("/proc/self/attr/current")
	if !ok || content == "" {
		return nil
	}
	profile := strings.TrimRight(strings.TrimSpace(content), "\x00")
	if profile == "unconfined" || profile == "" {
		shown := profile
		if shown == "" {
			shown = "(empty)"
		}
		return []findings.Finding{{
			ID:           "EW-PRIV-006",
			Title:        "AppArmor unconfined",
			Severity:     findings.SevMedium,
			Confidence:   findings.ConfMedium,
			Category:     findings.CatPrivileges,
			Evidence:     "AppArmor profile: " + shown,
			WhyItMatters: "Without an AppArmor profile, the container lacks mandatory access-control restrictions on file and network operations.",
			Remediation:  "Apply the default container-runtime AppArmor profile or a custom profile.",
			References:   []string{"https://docs.docker.com/engine/security/apparmor/"},
		}}
	}
	return nil
}

// SELinuxCheck reports SELinux in permissive mode.
type SELinuxCheck struct{}

func (SELinuxCheck) ID() string                     { return "EW-PRIV-007" }
func (SELinuxCheck) Name() string                   { return "selinux-status" }
func (SELinuxCheck) Category() findings.Category    { return findings.CatPrivileges }
func (SELinuxCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c SELinuxCheck) Evaluate(ctx Context) []findings.Finding {
	content, ok := ctx.Src.ReadFile("/sys/fs/selinux/enforce")
	if !ok {
		return nil
	}
	if strings.TrimSpace(content) == "0" {
		return []findings.Finding{{
			ID:           "EW-PRIV-007",
			Title:        "SELinux in permissive mode",
			Severity:     findings.SevMedium,
			Confidence:   findings.ConfMedium,
			Category:     findings.CatPrivileges,
			Evidence:     "SELinux enforce=0 (permissive)",
			WhyItMatters: "SELinux in permissive mode logs policy violations but does not enforce them, reducing defense-in-depth.",
			Remediation:  "Set SELinux to enforcing mode where supported.",
		}}
	}
	return nil
}

// AmbientCapabilitiesCheck inspects CapAmb (EW-PRIV-010). Ambient capabilities
// are inherited across execve() even by non-privileged, non-SUID executables,
// so a non-empty ambient set expands the privilege surface to every child
// process in the container. Metadata-only: it reads /proc/self/status.
type AmbientCapabilitiesCheck struct{}

func (AmbientCapabilitiesCheck) ID() string                     { return "EW-PRIV-010" }
func (AmbientCapabilitiesCheck) Name() string                   { return "ambient-capabilities" }
func (AmbientCapabilitiesCheck) Category() findings.Category    { return findings.CatPrivileges }
func (AmbientCapabilitiesCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c AmbientCapabilitiesCheck) Evaluate(ctx Context) []findings.Finding {
	status, ok := ctx.Src.ReadFile("/proc/self/status")
	if !ok {
		return nil
	}
	hexStr, ok := statusField(status, "CapAmb")
	if !ok {
		return nil
	}
	val, err := strconv.ParseUint(hexStr, 16, 64)
	if err != nil || val == 0 {
		return nil
	}
	caps := parseCapHex(hexStr)
	var dangerous map[string]bool
	for name := range caps {
		if dangerousCaps[name] {
			if dangerous == nil {
				dangerous = map[string]bool{}
			}
			dangerous[name] = true
		}
	}
	if len(dangerous) > 0 {
		return []findings.Finding{{
			ID:           "EW-PRIV-010",
			Title:        "Dangerous ambient capabilities set",
			Severity:     findings.SevMedium,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatPrivileges,
			Evidence:     fmt.Sprintf("CapAmb=%s — dangerous: %s", hexStr, strings.Join(sortedKeys(dangerous), ", ")),
			WhyItMatters: "Ambient capabilities are inherited by child processes across execve() even for non-privileged, non-SUID executables, so every process spawned in this container carries these capabilities.",
			Remediation:  "Remove ambient capabilities (drop ambientCapabilities from the container spec, or `--cap-drop ALL` in Docker).",
			References:   []string{"https://man7.org/linux/man-pages/man7/capabilities.7.html"},
		}}
	}
	return []findings.Finding{{
		ID:           "EW-PRIV-010",
		Title:        "Non-zero ambient capabilities (non-dangerous set)",
		Severity:     findings.SevLow,
		Confidence:   findings.ConfHigh,
		Category:     findings.CatPrivileges,
		Evidence:     fmt.Sprintf("CapAmb=%s — caps: %s", hexStr, strings.Join(sortedKeys(caps), ", ")),
		WhyItMatters: "Non-dangerous ambient capabilities still widen the privilege surface of every child process in the container.",
		Remediation:  "Review whether ambient capabilities are required; drop them if not.",
	}}
}
