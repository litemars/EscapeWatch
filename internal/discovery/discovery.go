// Package discovery performs read-only environment detection. Discovery never
// attempts a control operation; it only identifies the container, Kubernetes,
// runtime, and kernel context and which evidence sources are accessible.
package discovery

import (
	"os"
	"strings"

	"github.com/litemars/escapewatch/internal/evidence"
)

// Environment holds detected runtime context. All fields come from read-only
// observation; unknown values are left zero/empty rather than guessed.
type Environment struct {
	IsContainer       bool
	IsDocker          bool
	IsKubernetes      bool
	IsContainerd      bool
	IsHost            bool
	IsRootless        bool
	AllowActiveProbes bool
	KernelVersion     string
	CgroupVersion     string
	InitProcess       string
	Hostname          string
	ContainerID       string
	RuntimeHints      []string
}

// Summary is a short human-readable context label.
func (e Environment) Summary() string {
	parts := []string{}
	switch {
	case e.IsKubernetes:
		parts = append(parts, "Kubernetes pod")
	case e.IsDocker:
		parts = append(parts, "Docker container")
	case e.IsContainerd:
		parts = append(parts, "containerd container")
	case e.IsContainer:
		parts = append(parts, "container (unknown runtime)")
	default:
		parts = append(parts, "host")
	}
	if e.IsRootless {
		parts = append(parts, "rootless")
	}
	return strings.Join(parts, ", ")
}

const saTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"

// Detect inspects the given Source and returns the environment. The Source is
// injectable so detection can be tested against fixtures.
func Detect(src evidence.Source) Environment {
	env := Environment{}

	if src.Exists("/.dockerenv") {
		env.IsContainer = true
		env.IsDocker = true
		env.RuntimeHints = append(env.RuntimeHints, "docker")
	}
	if src.Exists("/run/.containerenv") {
		env.IsContainer = true
		env.RuntimeHints = append(env.RuntimeHints, "podman")
	}

	if _, ok := os.LookupEnv("KUBERNETES_SERVICE_HOST"); ok || src.Exists(saTokenPath) {
		env.IsContainer = true
		env.IsKubernetes = true
		env.RuntimeHints = append(env.RuntimeHints, "kubernetes")
	}

	if cgroup, ok := src.ReadFile("/proc/self/cgroup"); ok {
		if strings.Contains(cgroup, "docker") {
			env.IsContainer, env.IsDocker = true, true
		}
		if strings.Contains(cgroup, "containerd") || strings.Contains(cgroup, "cri-containerd") {
			env.IsContainer, env.IsContainerd = true, true
			env.RuntimeHints = append(env.RuntimeHints, "containerd")
		}
		if strings.Contains(cgroup, "kubepods") {
			env.IsContainer = true
		}
	}

	// cgroup version: v2 exposes a unified controllers file at the root.
	if src.Exists("/sys/fs/cgroup/cgroup.controllers") {
		env.CgroupVersion = "v2"
	} else if src.Exists("/sys/fs/cgroup") {
		env.CgroupVersion = "v1"
	}

	if osrelease, ok := src.ReadFile("/proc/sys/kernel/osrelease"); ok {
		env.KernelVersion = strings.TrimSpace(osrelease)
	}

	if comm, ok := src.ReadFile("/proc/1/comm"); ok {
		env.InitProcess = strings.TrimSpace(comm)
	}

	// Rootless indicator: UID 0 inside the container is not mapped to host UID 0.
	if uidMap, ok := src.ReadFile("/proc/self/uid_map"); ok {
		env.IsRootless = !mapsInitialRoot(uidMap)
	}

	if h, err := os.Hostname(); err == nil {
		env.Hostname = h
	}

	env.IsHost = !env.IsContainer
	return env
}

// mapsInitialRoot reports whether inside-UID 0 maps to outside-UID 0 (i.e. the
// initial user namespace). A false result indicates user-namespace remapping.
func mapsInitialRoot(uidMap string) bool {
	for _, line := range strings.Split(uidMap, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		if f[0] == "0" && f[2] != "0" {
			return f[1] == "0"
		}
	}
	// No mapping for inside-0: treat as initial namespace (unknown-safe).
	return true
}
