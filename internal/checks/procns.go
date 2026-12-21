package checks

import (
	"sort"
	"strconv"
	"strings"

	"github.com/litemars/escapewatch/internal/evidence"
)

// kernelThreadPrefixes are comm prefixes of well-known kernel threads. Kernel
// threads only exist in the host PID namespace, so seeing one is definitive
// evidence of host PID sharing. comm is truncated to 15 bytes, so match by
// prefix.
var kernelThreadPrefixes = []string{
	"kthreadd", "kworker/", "ksoftirqd/", "migration/", "rcu_", "watchdog/",
	"cpuhp/", "idle_inject/", "kdevtmpfs", "kcompactd", "khugepaged", "kswapd",
	"oom_reaper",
}

// readNSInode returns the namespace inode link for /proc/<pid>/ns/<ns>.
func readNSInode(src evidence.Source, pid, ns string) (string, bool) {
	return src.ReadLink("/proc/" + pid + "/ns/" + ns)
}

// isKernelThread reports whether a PID is a kernel thread: an empty cmdline and
// a recognizable comm prefix.
func isKernelThread(src evidence.Source, pid string) bool {
	cmdline, ok := src.ReadFile("/proc/" + pid + "/cmdline")
	if !ok {
		return false
	}
	if strings.TrimSpace(strings.ReplaceAll(cmdline, "\x00", "")) != "" {
		return false
	}
	comm, ok := src.ReadFile("/proc/" + pid + "/comm")
	if !ok {
		return false
	}
	comm = strings.TrimSpace(comm)
	if comm == "" {
		return false
	}
	for _, p := range kernelThreadPrefixes {
		if strings.HasPrefix(comm, p) {
			return true
		}
	}
	return false
}

// listPIDs returns the numeric PID entries under /proc, sorted ascending.
func listPIDs(src evidence.Source) []string {
	entries, ok := src.ListDir("/proc")
	if !ok {
		return nil
	}
	var pids []string
	for _, e := range entries {
		if isAllDigits(e) {
			pids = append(pids, e)
		}
	}
	sort.Slice(pids, func(i, j int) bool {
		a, _ := strconv.Atoi(pids[i])
		b, _ := strconv.Atoi(pids[j])
		return a < b
	})
	return pids
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
