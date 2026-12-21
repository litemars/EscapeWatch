package checks

import (
	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

// runtimeSocketPaths are well-known container runtime control sockets. Their
// presence inside a workload is a control interface to the host runtime.
var runtimeSocketPaths = []string{
	"/var/run/docker.sock",
	"/run/docker.sock",
	"/run/containerd/containerd.sock",
	"/var/run/containerd/containerd.sock",
	"/var/run/crio/crio.sock",
	"/run/crio/crio.sock",
	"/run/podman/podman.sock",
}

// RuntimeSocketCheck reports mounted container runtime sockets. It inspects
// path existence only (metadata); it never connects to the socket or issues a
// control request. Local read only.
type RuntimeSocketCheck struct{}

func (RuntimeSocketCheck) ID() string                     { return "EW-FS-001" }
func (RuntimeSocketCheck) Name() string                   { return "docker-socket" }
func (RuntimeSocketCheck) Category() findings.Category    { return findings.CatFilesystem }
func (RuntimeSocketCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c RuntimeSocketCheck) Evaluate(ctx Context) []findings.Finding {
	var out []findings.Finding
	for _, p := range runtimeSocketPaths {
		if !ctx.Src.Exists(p) {
			continue
		}
		out = append(out, findings.Finding{
			ID:           "EW-FS-001",
			Title:        "Container runtime socket mounted",
			Severity:     findings.SevCritical,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatFilesystem,
			Evidence:     "Socket found: " + p,
			WhyItMatters: "A mounted runtime socket is a control interface to the host runtime; its exposure weakens the container-to-host boundary.",
			Remediation:  "Do not mount the runtime socket into workloads. If a sidecar needs it, use a brokered, least-privilege proxy.",
			References:   []string{"https://docs.docker.com/engine/security/"},
		})
	}
	return out
}
