package checks

import (
	"fmt"
	"strings"

	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

const psRef = "https://kubernetes.io/docs/concepts/security/pod-security-standards/"

// HostPIDCheck detects host PID namespace sharing by the visibility of kernel
// threads, which only ever run in the host PID namespace.
type HostPIDCheck struct{}

func (HostPIDCheck) ID() string                     { return "EW-NS-001" }
func (HostPIDCheck) Name() string                   { return "host-pid" }
func (HostPIDCheck) Category() findings.Category    { return findings.CatNamespaces }
func (HostPIDCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c HostPIDCheck) Evaluate(ctx Context) []findings.Finding {
	pids := listPIDs(ctx.Src)
	if len(pids) == 0 {
		return nil
	}
	pidNS1, _ := readNSInode(ctx.Src, "1", "pid")

	var sightings []string
	for _, pid := range pids {
		if len(sightings) >= 5 {
			break
		}
		if isKernelThread(ctx.Src, pid) {
			comm, _ := ctx.Src.ReadFile("/proc/" + pid + "/comm")
			sightings = append(sightings, fmt.Sprintf("PID %s=[%s]", pid, strings.TrimSpace(comm)))
		}
	}
	if len(sightings) == 0 {
		return nil
	}
	ns := pidNS1
	if ns == "" {
		ns = "unknown"
	}
	return []findings.Finding{{
		ID:         "EW-NS-001",
		Title:      "Host PID namespace shared",
		Severity:   findings.SevHigh,
		Confidence: findings.ConfHigh,
		Category:   findings.CatNamespaces,
		Evidence: fmt.Sprintf("Kernel threads visible: %s; PID ns: %s; total visible PIDs: %d",
			strings.Join(sightings, ", "), ns, len(pids)),
		WhyItMatters: "Kernel threads only run in the host PID namespace, so their visibility proves the container shares it. Host PID sharing exposes all host processes: cmdlines, environment variables, signals, and (with CAP_SYS_PTRACE) memory access.",
		Remediation:  "Set hostPID: false in the pod spec or remove --pid=host.",
		References:   []string{psRef},
	}}
}

// HostNetworkCheck detects host network namespace sharing, primarily by
// comparing the current task's net namespace inode with host PID 1's.
type HostNetworkCheck struct{}

func (HostNetworkCheck) ID() string                     { return "EW-NS-002" }
func (HostNetworkCheck) Name() string                   { return "host-network" }
func (HostNetworkCheck) Category() findings.Category    { return findings.CatNamespaces }
func (HostNetworkCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

var hostNetIndicators = []string{"docker0", "ens", "enp", "wlan", "br-", "virbr"}

func (c HostNetworkCheck) Evaluate(ctx Context) []findings.Finding {
	netSelf, okSelf := readNSInode(ctx.Src, "self", "net")
	netOne, okOne := readNSInode(ctx.Src, "1", "net")

	ifaces, _ := ctx.Src.ListDir("/sys/class/net")

	if isKernelThread(ctx.Src, "2") && okSelf && okOne && netSelf == netOne {
		list := "unknown"
		if len(ifaces) > 0 {
			list = strings.Join(ifaces, ", ")
		}
		return []findings.Finding{{
			ID:           "EW-NS-002",
			Title:        "Host network namespace shared",
			Severity:     findings.SevHigh,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatNamespaces,
			Evidence:     fmt.Sprintf("Current task net ns (%s) == host PID 1 net ns. Interfaces: %s", netSelf, list),
			WhyItMatters: "Host network namespace exposes all host interfaces, allows binding to any port, and can intercept host traffic.",
			Remediation:  "Set hostNetwork: false in the pod spec or remove --net=host.",
			References:   []string{psRef},
		}}
	}

	// Fallback: interface-name heuristic when ns inodes are unavailable.
	if ifaces == nil {
		return nil
	}
	var nonLo, hostIfaces []string
	vethCount := 0
	for _, i := range ifaces {
		if i == "lo" {
			continue
		}
		nonLo = append(nonLo, i)
		for _, p := range hostNetIndicators {
			if strings.HasPrefix(i, p) {
				hostIfaces = append(hostIfaces, i)
				break
			}
		}
		if strings.HasPrefix(i, "veth") {
			vethCount++
		}
	}
	nsSelf := netSelf
	if nsSelf == "" {
		nsSelf = "unknown"
	}
	switch {
	case len(hostIfaces) > 0:
		return []findings.Finding{{
			ID:           "EW-NS-002",
			Title:        "Host network namespace likely shared",
			Severity:     findings.SevHigh,
			Confidence:   findings.ConfMedium,
			Category:     findings.CatNamespaces,
			Evidence:     fmt.Sprintf("Host-only interfaces visible: %s. All interfaces: %s. Net ns: %s", strings.Join(hostIfaces, ", "), strings.Join(ifaces, ", "), nsSelf),
			WhyItMatters: "Host network namespace exposes all host interfaces, allows binding to any port, and can intercept host traffic.",
			Remediation:  "Set hostNetwork: false in the pod spec or remove --net=host.",
		}}
	case vethCount >= 3 && len(nonLo) > 5:
		return []findings.Finding{{
			ID:           "EW-NS-002",
			Title:        "Host network namespace possibly shared",
			Severity:     findings.SevMedium,
			Confidence:   findings.ConfLow,
			Category:     findings.CatNamespaces,
			Evidence:     fmt.Sprintf("%d veth pairs visible among %d non-loopback interfaces. Net ns: %s", vethCount, len(nonLo), nsSelf),
			WhyItMatters: "Multiple veth pairs and many interfaces suggest the container shares the host network namespace.",
			Remediation:  "Verify network namespace isolation. Remove --net=host if present.",
		}}
	}
	return nil
}

// HostIPCCheck detects host IPC namespace sharing via inode comparison.
type HostIPCCheck struct{}

func (HostIPCCheck) ID() string                     { return "EW-NS-003" }
func (HostIPCCheck) Name() string                   { return "host-ipc" }
func (HostIPCCheck) Category() findings.Category    { return findings.CatNamespaces }
func (HostIPCCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c HostIPCCheck) Evaluate(ctx Context) []findings.Finding {
	ipcSelf, okSelf := readNSInode(ctx.Src, "self", "ipc")
	ipcOne, okOne := readNSInode(ctx.Src, "1", "ipc")
	if isKernelThread(ctx.Src, "2") && okSelf && okOne && ipcSelf == ipcOne {
		return []findings.Finding{{
			ID:           "EW-NS-003",
			Title:        "Host IPC namespace shared",
			Severity:     findings.SevMedium,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatNamespaces,
			Evidence:     fmt.Sprintf("Current task ipc ns (%s) == host PID 1 ipc ns", ipcSelf),
			WhyItMatters: "Host IPC namespace lets the container access shared memory segments and semaphores of host processes, enabling data exfiltration or tampering.",
			Remediation:  "Set hostIPC: false in the pod spec or remove --ipc=host.",
			References:   []string{psRef},
		}}
	}
	// Fallback: /dev/shm heuristic.
	if entries, ok := ctx.Src.ListDir("/dev/shm"); ok && len(entries) > 10 {
		nsSelf := ipcSelf
		if nsSelf == "" {
			nsSelf = "unknown"
		}
		return []findings.Finding{{
			ID:           "EW-NS-003",
			Title:        "Host IPC namespace possibly shared",
			Severity:     findings.SevMedium,
			Confidence:   findings.ConfLow,
			Category:     findings.CatNamespaces,
			Evidence:     fmt.Sprintf("IPC ns: %s, %d entries in /dev/shm", nsSelf, len(entries)),
			WhyItMatters: "Host IPC namespace lets the container access shared memory segments of host processes.",
			Remediation:  "Set hostIPC: false in the pod spec or remove --ipc=host.",
		}}
	}
	return nil
}

// HostUTSCheck detects host UTS namespace sharing via inode comparison.
type HostUTSCheck struct{}

func (HostUTSCheck) ID() string                     { return "EW-NS-004" }
func (HostUTSCheck) Name() string                   { return "host-uts" }
func (HostUTSCheck) Category() findings.Category    { return findings.CatNamespaces }
func (HostUTSCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c HostUTSCheck) Evaluate(ctx Context) []findings.Finding {
	utsSelf, okSelf := readNSInode(ctx.Src, "self", "uts")
	utsOne, okOne := readNSInode(ctx.Src, "1", "uts")
	if isKernelThread(ctx.Src, "2") && okSelf && okOne && utsSelf == utsOne {
		return []findings.Finding{{
			ID:           "EW-NS-004",
			Title:        "Host UTS namespace shared",
			Severity:     findings.SevLow,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatNamespaces,
			Evidence:     fmt.Sprintf("Current task uts ns (%s) == host PID 1 uts ns", utsSelf),
			WhyItMatters: "Sharing the host UTS namespace lets the container read and modify the system hostname, which some audit systems, admission selectors, and node-identity checks rely on.",
			Remediation:  "Do not pass --uts=host. Kubernetes does not expose a standard hostUTS Pod field.",
			References:   []string{psRef},
		}}
	}
	return nil
}

// UserNamespaceAbsenceCheck reports that user-namespace remapping is not in
// effect (container UID 0 maps to host UID 0).
type UserNamespaceAbsenceCheck struct{}

func (UserNamespaceAbsenceCheck) ID() string                     { return "EW-NS-005" }
func (UserNamespaceAbsenceCheck) Name() string                   { return "user-namespace-absence" }
func (UserNamespaceAbsenceCheck) Category() findings.Category    { return findings.CatNamespaces }
func (UserNamespaceAbsenceCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c UserNamespaceAbsenceCheck) Evaluate(ctx Context) []findings.Finding {
	uidMap, ok := ctx.Src.ReadFile("/proc/self/uid_map")
	if !ok || strings.TrimSpace(uidMap) == "" {
		return nil
	}
	if !uidMapHasInitialRoot(uidMap) {
		return nil
	}
	return []findings.Finding{{
		ID:           "EW-NS-005",
		Title:        "User namespace remapping not active",
		Severity:     findings.SevMedium,
		Confidence:   findings.ConfHigh,
		Category:     findings.CatNamespaces,
		Evidence:     fmt.Sprintf("/proc/self/uid_map: '%s' — UID 0 inside container maps to UID 0 on host. User namespace remapping is not active. Container root = host root.", strings.TrimSpace(uidMap)),
		WhyItMatters: "Without user-namespace remapping, UID 0 inside the container is UID 0 on the host kernel, so any escape immediately yields host root. User namespaces remap container UIDs to unprivileged host UIDs, reducing the blast radius of any escape.",
		Remediation:  "Set hostUsers: false (Kubernetes >= 1.25; default support in 1.33) or use Docker rootless / userns-remap.",
		References:   []string{"https://kubernetes.io/blog/2025/04/25/userns-enabled-by-default/"},
	}}
}

// uidMapHasInitialRoot reports whether an inside-UID-0 line maps to outside-UID
// 0 with a positive range (i.e. no remapping of root).
func uidMapHasInitialRoot(uidMap string) bool {
	for _, line := range strings.Split(strings.TrimSpace(uidMap), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		if f[0] == "0" && f[1] == "0" && f[2] != "0" {
			return true
		}
	}
	return false
}
