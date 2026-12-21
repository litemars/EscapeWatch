// Command gen-examples regenerates the example reports under examples/ from a
// fixed, representative synthetic scenario rendered through the real formatters.
// A real scan only produces findings inside a Linux container, so this keeps the
// samples accurate and reproducible on any platform. Run from the repo root:
//
//	go run ./cmd/gen-examples   (or: make examples)
package main

import (
	"fmt"
	"os"

	"github.com/litemars/escapewatch/internal/advisories"
	"github.com/litemars/escapewatch/internal/checks"
	"github.com/litemars/escapewatch/internal/discovery"
	"github.com/litemars/escapewatch/internal/evaluation"
	"github.com/litemars/escapewatch/internal/findings"
	"github.com/litemars/escapewatch/internal/output"
)

func scenario() evaluation.Result {
	env := discovery.Environment{
		IsContainer:   true,
		IsDocker:      true,
		IsKubernetes:  true,
		KernelVersion: "6.1.0-21-amd64",
		CgroupVersion: "v1",
		InitProcess:   "pause",
		Hostname:      "demo-pod",
		ContainerID:   "9f1c2a3b4d5e6f70",
		RuntimeHints:  []string{"docker", "kubernetes"},
	}
	fs := []findings.Finding{
		{
			ID: "EW-PRIV-001", Title: "Privileged container detected",
			Severity: findings.SevCritical, Confidence: findings.ConfHigh, Category: findings.CatPrivileges,
			Evidence:     "All Linux capabilities present in CapEff; container is in the initial user namespace",
			WhyItMatters: "A privileged container has full host device access and can escape to the host via device access, mount manipulation, or kernel module loading.",
			Remediation:  "Remove --privileged. Grant only specific capabilities with --cap-add.",
			References:   []string{"https://docs.docker.com/engine/reference/run/#runtime-privilege-and-linux-capabilities"},
		},
		{
			ID: "EW-FS-001", Title: "Container runtime socket mounted",
			Severity: findings.SevCritical, Confidence: findings.ConfHigh, Category: findings.CatFilesystem,
			Evidence:     "Socket found: /var/run/docker.sock",
			WhyItMatters: "A mounted Docker socket is a control interface to the host runtime; its exposure weakens the container-to-host boundary.",
			Remediation:  "Do not mount the runtime socket into workloads. If a sidecar needs it, use a brokered, least-privilege proxy.",
			References:   []string{"https://docs.docker.com/engine/security/"},
		},
		{
			ID: "EW-PRIV-004", Title: "Seccomp disabled",
			Severity: findings.SevHigh, Confidence: findings.ConfHigh, Category: findings.CatPrivileges,
			Evidence:     "Seccomp field in /proc/self/status reports mode 0 (disabled)",
			WhyItMatters: "Without seccomp the container can invoke any syscall, enlarging the kernel attack surface.",
			Remediation:  "Apply the default runtime seccomp profile or a custom profile.",
		},
		{
			ID: "EW-RT-003", Title: "containerd version in CVE-2020-15257 range",
			Severity: findings.SevHigh, Confidence: findings.ConfMedium, Category: findings.CatRuntime,
			Evidence:     "containerd 1.3.4 is at or below the CVE-2020-15257 fixed version; backport status unknown",
			WhyItMatters: "An affected containerd exposes the host-net containerd-shim API; this is a potential exposure, not a confirmed escape, because distributions may have backported the fix.",
			Remediation:  "Confirm the distribution's patched status and upgrade containerd if unpatched.",
			References:   advisories.Refs("CVE-2020-15257"),
		},
		{
			ID: "EW-SECRET-001", Title: "Sensitive environment variables detected (3)",
			Severity: findings.SevMedium, Confidence: findings.ConfMedium, Category: findings.CatSecrets,
			Evidence:     "3 environment variables match secret-like key patterns (values redacted)",
			WhyItMatters: "Secrets in the environment are visible to any process in the container and leak into logs and crash dumps.",
			Remediation:  "Move secrets to a mounted secret store or a secrets manager; do not pass them via env.",
		},
		{
			ID: "EW-PRIV-009", Title: "no_new_privs not set",
			Severity: findings.SevLow, Confidence: findings.ConfHigh, Category: findings.CatPrivileges,
			Evidence:     "NoNewPrivs is 0 in /proc/self/status",
			WhyItMatters: "Without no_new_privs, a child process can gain privileges via SUID binaries.",
			Remediation:  "Set allowPrivilegeEscalation: false (Kubernetes) or --security-opt no-new-privileges.",
		},
		{
			ID: "EW-K8S-003", Title: "Kubernetes API server reachable",
			Severity: findings.SevInfo, Confidence: findings.ConfHigh, Category: findings.CatKubernetes,
			Evidence:     "API server reachable at 10.96.0.1:443 within the bounded timeout",
			WhyItMatters: "API reachability is expected for most pods; it is reported as context, not a weakness.",
			Remediation:  "No action required. Ensure NetworkPolicy and RBAC are scoped to the workload's needs.",
		},
	}
	return evaluation.Result{Env: env, Findings: fs, CheckCount: len(checks.Default())}
}

func main() {
	res := scenario()

	js, err := output.JSON(res)
	if err != nil {
		fmt.Fprintln(os.Stderr, "json:", err)
		os.Exit(1)
	}
	sarif, err := output.SARIF(res)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sarif:", err)
		os.Exit(1)
	}
	term := output.Text(res, false)

	writes := map[string]string{
		"examples/sample_report.json":         js + "\n",
		"examples/sample_report.sarif":        sarif + "\n",
		"examples/sample_terminal_output.txt": term + "\n",
	}
	for path, body := range writes {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write", path, err)
			os.Exit(1)
		}
	}
	fmt.Println("Wrote examples/sample_report.json, sample_report.sarif, sample_terminal_output.txt")
}
