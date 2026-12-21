package checks

import (
	"path"
	"sort"
	"strings"

	"github.com/litemars/escapewatch/internal/advisories"
	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

// socketSearchDirs are the directories scanned for UNIX sockets.
var socketSearchDirs = []string{"/var/run", "/run", "/tmp", "/run/user"}

// knownSocket maps a socket-name substring to a runtime and severity.
type knownSocket struct {
	pattern  string
	runtime  string
	severity findings.Severity
}

// knownSockets is ordered so the first matching pattern wins deterministically.
var knownSockets = []knownSocket{
	{"docker.sock", "Docker", findings.SevCritical},
	{"dockershim.sock", "Docker shim", findings.SevCritical},
	{"containerd.sock", "containerd", findings.SevCritical},
	{"crio.sock", "CRI-O", findings.SevCritical},
	{"podman.sock", "Podman", findings.SevCritical},
	{"frakti.sock", "Frakti", findings.SevHigh},
	{"kubelet", "Kubelet", findings.SevHigh},
}

// abstractSocketDangerous are substrings in abstract socket names that indicate
// a reachable runtime control API.
var abstractSocketDangerous = []string{"containerd-shim", "containerd", "crio", "dockerd", "podman"}

// walkFiles returns entry paths under root up to maxDepth levels deep, using
// read-only directory listing. A non-listable path (a file or an inaccessible
// directory) simply yields no children, so the walk is metadata-only.
func walkFiles(src evidence.Source, root string, maxDepth int) []string {
	var out []string
	var rec func(dir string, depth int)
	rec = func(dir string, depth int) {
		names, ok := src.ListDir(dir)
		if !ok {
			return
		}
		for _, n := range names {
			full := strings.TrimRight(dir, "/") + "/" + n
			out = append(out, full)
			if depth+1 <= maxDepth {
				rec(full, depth+1)
			}
		}
	}
	rec(root, 0)
	return out
}

// findUnixSockets returns the writable UNIX sockets discoverable under the
// search dirs, deduplicated and sorted. Writability and socket-type are both
// metadata checks; nothing connects to any socket.
func findUnixSockets(src evidence.Source) []string {
	seen := map[string]bool{}
	var out []string
	for _, d := range socketSearchDirs {
		for _, full := range walkFiles(src, d, 3) {
			if seen[full] {
				continue
			}
			if src.IsSocket(full) && writable(src, full) {
				seen[full] = true
				out = append(out, full)
			}
		}
	}
	sort.Strings(out)
	return out
}

// UnixSocketDiscoveryCheck discovers UNIX sockets and flags known runtime
// sockets (EW-SOCK-001) and an inventory of other sockets (EW-SOCK-002). Local,
// metadata only — it never connects.
type UnixSocketDiscoveryCheck struct{}

func (UnixSocketDiscoveryCheck) ID() string                     { return "EW-SOCK-001" }
func (UnixSocketDiscoveryCheck) Name() string                   { return "unix-socket-discovery" }
func (UnixSocketDiscoveryCheck) Category() findings.Category    { return findings.CatSockets }
func (UnixSocketDiscoveryCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c UnixSocketDiscoveryCheck) Evaluate(ctx Context) []findings.Finding {
	sockets := findUnixSockets(ctx.Src)

	var out []findings.Finding
	var other []string
	for _, sp := range sockets {
		base := path.Base(sp)
		matched := false
		for _, k := range knownSockets {
			if strings.Contains(base, k.pattern) {
				out = append(out, findings.Finding{
					ID:           "EW-SOCK-001",
					Title:        k.runtime + " socket found: " + sp,
					Severity:     k.severity,
					Confidence:   findings.ConfHigh,
					Category:     findings.CatSockets,
					Evidence:     "Runtime socket: " + sp,
					WhyItMatters: "A writable " + k.runtime + " socket is a control interface to the runtime, weakening the container-to-host boundary.",
					Remediation:  "Remove the " + k.runtime + " socket from the workload; if a sidecar needs it, use a brokered least-privilege proxy.",
				})
				matched = true
				break
			}
		}
		if !matched {
			other = append(other, sp)
		}
	}

	if len(other) > 0 {
		shown := other
		if len(shown) > 10 {
			shown = shown[:10]
		}
		out = append(out, findings.Finding{
			ID:           "EW-SOCK-002",
			Title:        "Other writable UNIX sockets found",
			Severity:     findings.SevInfo,
			Confidence:   findings.ConfLow,
			Category:     findings.CatSockets,
			Evidence:     "Sockets: " + strings.Join(shown, ", "),
			WhyItMatters: "Unknown writable sockets may expose management interfaces; they are reported for review, not as a confirmed weakness.",
			Remediation:  "Audit the UNIX sockets reachable from the workload and remove those not required.",
		})
	}
	return out
}

// AbstractSocketCheck scans /proc/net/unix for dangerous abstract sockets
// (EW-SOCK-004), e.g. a reachable containerd-shim API (CVE-2020-15257). It reads
// and parses the file only; it never connects.
type AbstractSocketCheck struct{}

func (AbstractSocketCheck) ID() string                     { return "EW-SOCK-004" }
func (AbstractSocketCheck) Name() string                   { return "abstract-socket-scan" }
func (AbstractSocketCheck) Category() findings.Category    { return findings.CatSockets }
func (AbstractSocketCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c AbstractSocketCheck) Evaluate(ctx Context) []findings.Finding {
	content, ok := ctx.Src.ReadFile("/proc/net/unix")
	if !ok {
		return nil
	}
	lines := strings.Split(content, "\n")
	if len(lines) > 0 {
		lines = lines[1:] // skip header
	}

	var out []findings.Finding
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 8 {
			continue
		}
		name := f[7]
		if !strings.HasPrefix(name, "@") {
			continue
		}
		lowered := strings.ToLower(name)
		if !containsAny(lowered, abstractSocketDangerous) {
			continue
		}
		out = append(out, findings.Finding{
			ID:           "EW-SOCK-004",
			Title:        "Dangerous abstract Unix socket visible: " + name,
			Severity:     findings.SevHigh,
			Confidence:   findings.ConfMedium,
			Category:     findings.CatSockets,
			Evidence:     "Abstract socket in /proc/net/unix: " + name,
			WhyItMatters: "Abstract sockets are reachable by any process sharing the network namespace. With host networking, a workload can reach the containerd-shim API and drive the runtime to launch privileged containers (CVE-2020-15257).",
			Remediation:  "Avoid host networking for untrusted workloads and upgrade containerd to >= 1.3.9 / 1.4.3, which moved the shim socket out of reach.",
			References:   advisories.Refs("CVE-2020-15257"),
		})
	}
	return out
}

// containsAny reports whether s contains any of the substrings.
func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
