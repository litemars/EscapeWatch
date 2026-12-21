package checks

import (
	"path/filepath"
	"strings"

	"github.com/litemars/escapewatch/internal/evidence"
)

// mountEntry is one parsed line of /proc/mounts.
type mountEntry struct {
	device     string
	mountpoint string
	fstype     string
	options    string
}

// parseMounts parses /proc/mounts (or a /proc/<pid>/mounts) into structured
// entries, mirroring the Python reference's parse_mounts.
func parseMounts(text string) []mountEntry {
	var out []mountEntry
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		out = append(out, mountEntry{device: f[0], mountpoint: f[1], fstype: f[2], options: f[3]})
	}
	return out
}

// hasOpt reports whether a comma-separated mount-option string contains opt.
func hasOpt(options, opt string) bool {
	for _, o := range strings.Split(options, ",") {
		if o == opt {
			return true
		}
	}
	return false
}

// isPathOrSubpath reports whether mp is exactly sensitive or a proper
// path-component child of it. Unlike strings.HasPrefix this does not match
// "/etcd-data" against "/etc" or "/home2" against "/home".
func isPathOrSubpath(mp, sensitive string) bool {
	if mp == sensitive {
		return true
	}
	return strings.HasPrefix(mp, strings.TrimRight(sensitive, "/")+"/")
}

// onReadonlyMount reports whether path's backing mount is definitely read-only.
// It resolves the longest matching mountpoint in /proc/mounts and inspects its
// options for "ro". Returns false when /proc/mounts is unavailable or no
// mountpoint matches (unknown is treated as not-read-only, so writability then
// depends on the access(2) metadata check). Mirrors the Python
// _is_on_readonly_mount gate on _is_writable.
func onReadonlyMount(src evidence.Source, path string) bool {
	mounts, ok := src.ReadFile("/proc/mounts")
	if !ok {
		return false
	}
	resolved := filepath.Clean(path)
	bestMP := ""
	bestRO := false
	for _, line := range strings.Split(mounts, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		mp := f[1]
		if resolved == mp || strings.HasPrefix(resolved, strings.TrimRight(mp, "/")+"/") || mp == "/" {
			if len(mp) >= len(bestMP) {
				bestMP = mp
				bestRO = hasOpt(f[3], "ro")
			}
		}
	}
	return bestRO
}

// writable combines the read-only-mount gate with the access(2) metadata check:
// a path on a read-only mount is never writable, otherwise writability is the
// permission-metadata verdict. It never opens or writes the path.
func writable(src evidence.Source, path string) bool {
	if onReadonlyMount(src, path) {
		return false
	}
	return src.IsWritable(path)
}

// runningAsRoot reports whether the scanning task's real UID is 0, read from
// /proc/self/status (evidence-driven equivalent of getuid() == 0).
func runningAsRoot(src evidence.Source) bool {
	status, ok := src.ReadFile("/proc/self/status")
	if !ok {
		return false
	}
	v, ok := statusField(status, "Uid")
	if !ok {
		return false
	}
	f := strings.Fields(v)
	return len(f) > 0 && f[0] == "0"
}
