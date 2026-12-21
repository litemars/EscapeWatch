#!/usr/bin/env python3
"""Regenerate the example reports from a representative, synthetic scenario.

The sample outputs must reflect the current schema (finding states, no exploit
machinery), but a real scan only produces findings on a Linux container. This
script builds a fixed, representative privileged-container result in memory and
renders it through the real formatters, so the examples stay accurate and
reproducible on any platform.

Usage (from the repo root):

    PYTHONPATH=src python3 tools/build_examples.py
"""
from __future__ import annotations

import pathlib

from escapewatch.models import (
    AssessmentResult, Category, Confidence, EnvironmentInfo, Finding, Severity,
)
from escapewatch.formatters.json_fmt import JSONFormatter
from escapewatch.formatters.sarif_fmt import SARIFFormatter
from escapewatch.formatters.terminal_fmt import TerminalFormatter

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


def scenario() -> AssessmentResult:
    env = EnvironmentInfo(
        is_container=True, is_docker=True, is_kubernetes=True,
        kernel_version="6.1.0-21-amd64", cgroup_version="v1",
        init_process="pause", hostname="demo-pod",
        container_id="9f1c2a3b4d5e6f70",
        runtime_hints=["docker", "kubernetes"],
    )
    findings = [
        Finding(
            "EW-PRIV-001", "Privileged container detected",
            Severity.CRITICAL, Confidence.HIGH, Category.PRIVILEGES,
            "All Linux capabilities present in CapEff; container context is initial user namespace",
            "A privileged container has full host device access and can escape to the host "
            "via device access, mount manipulation, or kernel module loading.",
            "Remove --privileged. Grant only specific capabilities with --cap-add.",
            references=["https://docs.docker.com/engine/reference/run/#runtime-privilege-and-linux-capabilities"],
        ),
        Finding(
            "EW-FS-001", "Container runtime socket mounted",
            Severity.CRITICAL, Confidence.HIGH, Category.FILESYSTEM,
            "Socket found: /var/run/docker.sock",
            "A mounted Docker socket is a control interface to the host runtime; its exposure "
            "weakens the container-to-host boundary.",
            "Do not mount the runtime socket into workloads. If a sidecar needs it, use a "
            "brokered, least-privilege proxy.",
            references=["https://docs.docker.com/engine/security/"],
        ),
        Finding(
            "EW-PRIV-004", "Seccomp disabled",
            Severity.HIGH, Confidence.HIGH, Category.PRIVILEGES,
            "Seccomp field in /proc/self/status reports mode 0 (disabled)",
            "Without seccomp the container can invoke any syscall, enlarging the kernel attack surface.",
            "Apply the default runtime seccomp profile or a custom profile.",
        ),
        Finding(
            "EW-RT-003", "containerd version in CVE-2020-15257 range",
            Severity.HIGH, Confidence.MEDIUM, Category.RUNTIME,
            "containerd 1.3.4 is at or below the CVE-2020-15257 fixed version; backport status unknown",
            "An affected containerd exposes the host-net containerd-shim API; this is a potential "
            "exposure, not a confirmed escape, because distributions may have backported the fix.",
            "Confirm the distribution's patched status and upgrade containerd if unpatched.",
            references=["https://github.com/advisories/GHSA-36xw-fx78-c5r4"],
        ),
        Finding(
            "EW-SECRET-001", "Sensitive environment variables detected (3)",
            Severity.MEDIUM, Confidence.MEDIUM, Category.SECRETS,
            "3 environment variables match secret-like key patterns (values redacted)",
            "Secrets in the environment are visible to any process in the container and leak "
            "into logs and crash dumps.",
            "Move secrets to a mounted secret store or a secrets manager; do not pass them via env.",
        ),
        Finding(
            "EW-PRIV-009", "no_new_privs not set",
            Severity.LOW, Confidence.HIGH, Category.PRIVILEGES,
            "NoNewPrivs is 0 in /proc/self/status",
            "Without no_new_privs, a child process can gain privileges via SUID binaries.",
            "Set allowPrivilegeEscalation: false (Kubernetes) or --security-opt no-new-privileges.",
        ),
        Finding(
            "EW-K8S-003", "Kubernetes API server reachable",
            Severity.INFO, Confidence.HIGH, Category.KUBERNETES,
            "API server reachable at https://10.96.0.1:443 within bounded timeout",
            "API reachability is expected for most pods; it is reported as context, not a weakness.",
            "No action required. Ensure NetworkPolicy and RBAC are scoped to the workload's needs.",
        ),
    ]
    return AssessmentResult(environment=env, findings=findings, check_count=47)


def main() -> None:
    result = scenario()
    (EXAMPLES / "sample_report.json").write_text(JSONFormatter().format(result) + "\n")
    (EXAMPLES / "sample_report.sarif").write_text(SARIFFormatter().format(result) + "\n")
    (EXAMPLES / "sample_terminal_output.txt").write_text(
        TerminalFormatter(no_color=True).format(result) + "\n"
    )
    print("Wrote examples/sample_report.json, sample_report.sarif, sample_terminal_output.txt")


if __name__ == "__main__":
    main()
