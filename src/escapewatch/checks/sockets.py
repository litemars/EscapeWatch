from __future__ import annotations

import os
import socket
import stat
from pathlib import Path

from escapewatch.checks.base import BaseCheck, register_check
from escapewatch.models import Category, Confidence, Finding, Severity

# Common UNIX socket directories to scan
SOCKET_SEARCH_DIRS = [
    "/var/run",
    "/run",
    "/tmp",
    "/run/user",
]

# Known runtime and management socket names
KNOWN_SOCKETS = {
    "docker.sock": ("Docker", Severity.CRITICAL),
    "dockershim.sock": ("Docker shim", Severity.CRITICAL),
    "containerd.sock": ("containerd", Severity.CRITICAL),
    "crio.sock": ("CRI-O", Severity.CRITICAL),
    "podman.sock": ("Podman", Severity.CRITICAL),
    "frakti.sock": ("Frakti", Severity.HIGH),
    "kubelet": ("Kubelet", Severity.HIGH),
}

# Substrings in abstract socket names that indicate dangerous runtime APIs
ABSTRACT_SOCKET_DANGEROUS = (
    "containerd-shim",
    "containerd",
    "crio",
    "dockerd",
    "podman",
)

# Ports commonly associated with container runtime or management services
DANGEROUS_PORTS = {
    2375: "Docker (unencrypted)",
    2376: "Docker (TLS)",
    10250: "Kubelet API",
    10255: "Kubelet read-only",
    10256: "Kube-proxy health",
    6443: "Kubernetes API server",
    8080: "Kubernetes API (insecure)",
    4243: "Docker (legacy)",
    2379: "etcd client",
    2380: "etcd peer",
}


def _probe_unauthenticated_service(port: int) -> str | None:
    targets = {
        2375: ("/_ping", b"OK"),
        4243: ("/_ping", b"OK"),
        8080: ("/version", b"gitVersion"),
        10255: ("/pods", b"items"),
        2379: ("/version", b"etcdserver"),
    }
    target = targets.get(port)
    if target is None:
        return None
    path, expected = target
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1) as sock:
            sock.sendall(
                f"GET {path} HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode()
            )
            data = sock.recv(65536)
    except OSError:
        return None
    if b" 200 " not in data.split(b"\r\n", 1)[0] or expected not in data:
        return None
    return data.split(b"\r\n", 1)[0].decode("ascii", "replace")


def find_unix_sockets(search_dirs: list[str]) -> list[str]:
    """Find UNIX socket files in specified directories."""
    sockets = []
    for d in search_dirs:
        try:
            for root, _dirs, files in os.walk(d):
                for f in files:
                    full_path = os.path.join(root, f)
                    try:
                        st = os.stat(full_path)
                        if stat.S_ISSOCK(st.st_mode) and os.access(
                            full_path, os.W_OK, effective_ids=True
                        ):
                            sockets.append(full_path)
                    except OSError:
                        pass
                # Don't recurse too deep
                if root.count(os.sep) - d.count(os.sep) > 3:
                    break
        except OSError:
            pass
    return sorted(set(os.path.realpath(path) for path in sockets))


@register_check
class UnixSocketDiscoveryCheck(BaseCheck):
    """Discover UNIX sockets and identify known runtime sockets."""

    name = "unix-socket-discovery"
    description = "Discovers UNIX sockets and identifies runtime sockets"
    category = Category.SOCKETS

    def run(self) -> list[Finding]:
        findings: list[Finding] = []

        sockets = find_unix_sockets(SOCKET_SEARCH_DIRS)

        # Check each socket against known patterns
        runtime_sockets = []
        other_sockets = []

        for sock_path in sockets:
            basename = os.path.basename(sock_path)
            matched = False
            for name_pattern, (runtime_name, severity) in KNOWN_SOCKETS.items():
                if name_pattern in basename:
                    runtime_sockets.append((sock_path, runtime_name, severity))
                    matched = True
                    break
            if not matched:
                other_sockets.append(sock_path)

        for sock_path, runtime_name, severity in runtime_sockets:
            findings.append(Finding(
                id="EW-SOCK-001",
                title=f"{runtime_name} socket found: {sock_path}",
                severity=severity,
                confidence=Confidence.HIGH,
                category=Category.SOCKETS,
                evidence=f"Runtime socket: {sock_path}",
                why_it_matters=(
                    f"Access to the {runtime_name} socket may allow controlling "
                    "the container runtime and escaping the container."
                ),
                remediation=f"Remove the {runtime_name} socket mount from the container.",
                references=[],
            ))

        if other_sockets:
            findings.append(Finding(
                id="EW-SOCK-002",
                title=f"Other UNIX sockets found ({len(other_sockets)})",
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                category=Category.SOCKETS,
                evidence=f"Sockets: {', '.join(other_sockets[:10])}",
                why_it_matters="Unknown sockets may expose management interfaces.",
                remediation="Audit UNIX sockets accessible from the container.",
                references=[],
            ))

        return findings


@register_check
class DangerousPortsCheck(BaseCheck):
    """Check for localhost-exposed management ports."""

    name = "dangerous-ports"
    description = "Checks for dangerous localhost-exposed ports"
    category = Category.SOCKETS

    def run(self) -> list[Finding]:
        findings: list[Finding] = []

        if not self.environment.allow_active_probes:
            return findings

        open_ports = []
        for port, desc in DANGEROUS_PORTS.items():
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex(("127.0.0.1", port))
                sock.close()
                if result == 0:
                    fingerprint = _probe_unauthenticated_service(port)
                    if fingerprint:
                        open_ports.append((port, desc, fingerprint))
            except OSError:
                pass

        for port, desc, fingerprint in open_ports:
            severity = Severity.HIGH if port in (2375, 10250, 8080, 4243, 2379) else Severity.MEDIUM
            findings.append(Finding(
                id="EW-SOCK-003",
                title=f"Management port open: {port} ({desc})",
                severity=severity,
                confidence=Confidence.HIGH,
                category=Category.SOCKETS,
                evidence=(
                    f"Port {port} ({desc}) accepted unauthenticated protocol request: "
                    f"{fingerprint}"
                ),
                why_it_matters=(
                    f"Port {port} is associated with {desc}. Access to this service "
                    "may enable container escape or cluster compromise."
                ),
                remediation=(
                    f"Restrict access to port {port} with network policies. "
                    "Use authentication and TLS where supported."
                ),
                references=[],
            ))

        return findings


@register_check
class AbstractSocketCheck(BaseCheck):
    """Detect dangerous abstract Unix domain sockets visible in this netns.

    Abstract sockets are not filesystem-bound — they are accessible to any
    process sharing the network namespace. A container running with
    hostNetwork: true that can reach the containerd-shim API socket can be
    used to escape via CVE-2020-15257.
    """

    name = "abstract-socket-scan"
    description = "Scans /proc/net/unix for dangerous abstract sockets"
    category = Category.SOCKETS

    def run(self) -> list[Finding]:
        findings: list[Finding] = []

        content = self._read_file("/proc/net/unix")
        if not content:
            return findings

        dangerous_found: list[str] = []
        for line in content.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 8:
                continue
            name = parts[7]
            if not name:
                continue
            # Abstract sockets are encoded with a leading "@" by the kernel
            # when read from /proc/net/unix.
            if not name.startswith("@"):
                continue
            display = name
            lowered = name.lower()
            if any(token in lowered for token in ABSTRACT_SOCKET_DANGEROUS):
                dangerous_found.append(display)

        for sock_name in dangerous_found:
            findings.append(Finding(
                id="EW-SOCK-004",
                title=f"Dangerous abstract Unix socket visible: {sock_name}",
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                category=Category.SOCKETS,
                evidence=f"Abstract socket in /proc/net/unix: {sock_name}",
                why_it_matters=(
                    "Abstract Unix domain sockets are not visible as filesystem "
                    "entries and are only accessible within the same network "
                    "namespace. If the container shares the host network namespace "
                    "(hostNetwork: true), it can connect to the containerd-shim API "
                    "abstract socket and instruct the runtime to spawn arbitrary "
                    "privileged containers (CVE-2020-15257)."
                ),
                remediation=(
                    "Do not run containers with hostNetwork: true unless strictly "
                    "required. Upgrade containerd to >= 1.3.9 / 1.4.3 which moved "
                    "the shim socket to a path inaccessible to containers."
                ),
                references=[
                    "https://www.sentinelone.com/vulnerability-database/cve-2020-15257/",
                    "https://github.com/containerd/containerd/security/advisories/GHSA-36xw-fx78-c5r4",
                ],
            ))

        return findings
