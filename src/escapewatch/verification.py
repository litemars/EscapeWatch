from __future__ import annotations

import ctypes
import errno
import fcntl
import os
import platform
import re
import socket
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from escapewatch.exploits import (
    exploit_docker_host_write,
    exploit_kubernetes_host_write,
    verify_docker_api,
    verify_kubernetes_privileged_pod_admission,
)
from escapewatch.models import Finding, Severity, Verification, VerificationStatus


@dataclass
class VerificationContext:
    mode: str = "safe"
    exploit_image: str = ""
    timeout: float = 5
    payload_command: str = ""


def _verification(
    status: VerificationStatus,
    method: str,
    detail: str,
    exploit_id: str = "",
    mutating: bool = False,
) -> Verification:
    return Verification(status, method, detail, exploit_id, mutating)


def _evidence_path(evidence: str) -> str:
    paths = re.findall(r"(?:Socket found:|Runtime socket:)\s*([^,; ]+)", evidence)
    return paths[0] if paths else ""


def _verify_socket(finding: Finding, ctx: VerificationContext) -> Verification:
    path = _evidence_path(finding.evidence)
    if not path:
        return _verification(VerificationStatus.UNKNOWN, "socket-connect", "No socket path in evidence")
    if "docker" in os.path.basename(path).lower():
        if ctx.mode == "exploit":
            result = exploit_docker_host_write(
                path,
                ctx.exploit_image,
                max(ctx.timeout, 30),
                ctx.payload_command,
            )
            return _verification(
                VerificationStatus.CONFIRMED if result.worked else VerificationStatus.REJECTED,
                "disposable privileged container with host / bind",
                result.detail,
                "docker-host-write",
                True,
            )
        result = verify_docker_api(path, ctx.timeout)
        return _verification(
            VerificationStatus.UNKNOWN if result.worked else VerificationStatus.REJECTED,
            "Docker Engine API /_ping",
            (
                result.detail + "; ping does not prove that create/host-bind endpoints are authorized"
                if result.worked else result.detail
            ),
            "docker-host-write",
            False,
        )
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(ctx.timeout)
        sock.connect(path)
        sock.close()
    except OSError as exc:
        return _verification(VerificationStatus.REJECTED, "unix-socket-connect", str(exc))
    return _verification(
        VerificationStatus.UNKNOWN,
        "unix-socket-connect",
        "Connection succeeded, but runtime authorization and command execution were not proven",
    )


def _writable_paths(finding: Finding) -> list[str]:
    paths = re.findall(r"(/(?:sys|proc)/[^,; \]]+)", finding.evidence)
    return sorted(set(p.rstrip(".')") for p in paths))


def _mountpoint(finding: Finding) -> str:
    patterns = (
        r" mounted at (/[^,; ]+)",
        r" -> (/[^,; ]+)",
        r"^(/[^ ]+) \(src_root=",
    )
    for pattern in patterns:
        match = re.search(pattern, finding.evidence)
        if match:
            return match.group(1).rstrip(".')")
    return ""


def _verify_external_mount(finding: Finding, ctx: VerificationContext) -> Verification:
    mountpoint = _mountpoint(finding)
    if not mountpoint or not os.path.isdir(mountpoint):
        return _verification(VerificationStatus.REJECTED, "mount access", "Mountpoint is unavailable")
    if finding.id == "EW-FS-010" and "maps to host UID 0" not in finding.evidence:
        return _verification(
            VerificationStatus.REJECTED,
            "SUID host identity prerequisite",
            "The current task was not confirmed as host-mapped UID 0",
        )
    if ctx.mode != "exploit" or "read-only" in finding.evidence:
        try:
            next(os.scandir(mountpoint), None)
        except OSError as exc:
            return _verification(VerificationStatus.REJECTED, "mount read", str(exc))
        return _verification(
            VerificationStatus.CONFIRMED,
            "external source-root mount read",
            f"The current task read the externally sourced mount at {mountpoint}",
            "external-mount-access",
            False,
        )

    token = f".escapewatch-{os.getpid()}"
    marker = os.path.join(mountpoint, token)
    try:
        fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o700)
        os.write(fd, b"escapewatch-host-write")
        os.close(fd)
        with open(marker, "rb") as proof:
            worked = proof.read() == b"escapewatch-host-write"
        if finding.id == "EW-FS-010":
            os.chmod(marker, 0o4755)
            worked = worked and bool(os.stat(marker).st_mode & 0o4000)
    except OSError as exc:
        return _verification(VerificationStatus.REJECTED, "temporary mount marker", str(exc))
    finally:
        try:
            os.unlink(marker)
        except OSError:
            pass
    return _verification(
        VerificationStatus.CONFIRMED if worked else VerificationStatus.REJECTED,
        "temporary external-mount marker",
        f"Created, read, and removed a marker at {marker}",
        "host-bind-write" if finding.id != "EW-FS-010" else "suid-host-bind-plant",
        True,
    )


def _verify_kernel_write(finding: Finding, ctx: VerificationContext) -> Verification:
    paths = _writable_paths(finding)
    successful: list[str] = []
    failures: list[str] = []
    for path in paths:
        probe_path = path
        if os.path.isdir(probe_path):
            for candidate in ("cgroup.procs", "tasks", "notify_on_release"):
                nested = os.path.join(probe_path, candidate)
                if os.path.exists(nested):
                    probe_path = nested
                    break
        try:
            fd = os.open(probe_path, os.O_WRONLY | os.O_NONBLOCK)
            os.close(fd)
            successful.append(probe_path)
        except OSError as exc:
            failures.append(f"{probe_path}: {exc.strerror or exc}")
    if not successful:
        return _verification(
            VerificationStatus.REJECTED,
            "O_WRONLY permission probe",
            "; ".join(failures) or "No kernel paths extracted",
        )
    if finding.id == "EW-CHAIN-002":
        return _verification(
            VerificationStatus.UNKNOWN,
            "O_WRONLY release_agent probe",
            (
                f"Write access was accepted for {', '.join(successful)}, but child-cgroup "
                "release and host-visible payload execution were not exercised"
            ),
            "cgroup-release-agent-host-exec",
            False,
        )
    return _verification(
        VerificationStatus.CONFIRMED,
        "O_WRONLY permission probe",
        f"Kernel accepted MAY_WRITE open for: {', '.join(successful)}",
        "kernel-interface-write",
        False,
    )


def _verify_log_symlink(finding: Finding, ctx: VerificationContext) -> Verification:
    if ctx.mode != "exploit":
        return _verification(
            VerificationStatus.UNKNOWN,
            "log-mount correlation",
            "Existing escaping symlink observed, but privileged dereference was not exercised",
            "kubelet-log-symlink-read",
            False,
        )
    path = f"/var/log/.escapewatch-link-{os.getpid()}"
    try:
        os.symlink("/etc/hostname", path)
        worked = os.path.islink(path) and os.readlink(path) == "/etc/hostname"
    except OSError as exc:
        return _verification(VerificationStatus.REJECTED, "temporary escaping symlink", str(exc))
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    return _verification(
        VerificationStatus.UNKNOWN if worked else VerificationStatus.REJECTED,
        "temporary escaping symlink",
        "Symlink planting worked and was cleaned up; kubelet/collector dereference is still unproven",
        "kubelet-log-symlink-read",
        True,
    )


class _IOVec(ctypes.Structure):
    _fields_ = [("iov_base", ctypes.c_void_p), ("iov_len", ctypes.c_size_t)]


def _process_vm(pid: int, write: bool) -> tuple[bool, str]:
    perm = "rw" if write else "r"
    try:
        with open(f"/proc/{pid}/maps") as maps:
            lines = maps.readlines()
    except OSError as exc:
        return False, str(exc)
    target = None
    for line in lines:
        parts = line.split()
        if len(parts) < 2 or not parts[1].startswith(perm):
            continue
        try:
            target = int(parts[0].split("-", 1)[0], 16)
            break
        except ValueError:
            continue
    if target is None:
        return False, f"No {perm} mapping visible in PID {pid}"

    libc = ctypes.CDLL(None, use_errno=True)
    local = ctypes.c_ubyte()
    local_iov = _IOVec(ctypes.addressof(local), 1)
    remote_iov = _IOVec(target, 1)
    read_vm = getattr(libc, "process_vm_readv", None)
    write_vm = getattr(libc, "process_vm_writev", None)
    if read_vm is None or write_vm is None:
        return False, "process_vm_readv/writev are unavailable"
    result = read_vm(pid, ctypes.byref(local_iov), 1, ctypes.byref(remote_iov), 1, 0)
    if result != 1:
        err = ctypes.get_errno()
        return False, f"process_vm_readv denied: {os.strerror(err)}"
    if not write:
        return True, f"Read one byte from PID {pid} mapping at 0x{target:x}"
    result = write_vm(pid, ctypes.byref(local_iov), 1, ctypes.byref(remote_iov), 1, 0)
    if result != 1:
        err = ctypes.get_errno()
        return False, f"process_vm_writev denied: {os.strerror(err)}"
    return True, f"Wrote the original byte back to PID {pid} mapping at 0x{target:x}"


def _verify_process_injection(finding: Finding, ctx: VerificationContext) -> Verification:
    worked, detail = _process_vm(1, write=ctx.mode == "exploit")
    if not worked:
        status = VerificationStatus.REJECTED
    elif ctx.mode == "exploit":
        status = VerificationStatus.CONFIRMED
    else:
        status = VerificationStatus.UNKNOWN
        detail += "; process-memory write and execution control were not exercised"
    return _verification(
        status,
        "process_vm_readv" if ctx.mode != "exploit" else "same-byte process_vm_writev",
        detail,
        "host-process-memory-write",
        ctx.mode == "exploit",
    )


def _verify_abstract_socket(finding: Finding, ctx: VerificationContext) -> Verification:
    names = re.findall(r"@[^ ']+", finding.evidence)
    if not names:
        return _verification(VerificationStatus.UNKNOWN, "abstract-socket-connect", "No address found")
    name = names[0].rstrip(".')")
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(ctx.timeout)
        sock.connect("\x00" + name[1:])
        sock.close()
    except OSError as exc:
        return _verification(VerificationStatus.REJECTED, "abstract-socket-connect", str(exc))
    if finding.id == "EW-SOCK-004":
        return _verification(
            VerificationStatus.CONFIRMED,
            "abstract-socket-connect",
            "The current task connected to the visible abstract runtime socket",
            "abstract-runtime-socket-reachability",
            False,
        )
    return _verification(
        VerificationStatus.UNKNOWN,
        "abstract-socket-connect",
        "The shim accepted a connection, but no TTRPC operation or command execution was exercised",
        "containerd-shim-command-execution",
        False,
    )


def _syscall_number(name: str) -> int | None:
    arch = platform.machine().lower()
    table = {
        "x86_64": {"bpf": 321, "io_uring_setup": 425},
        "amd64": {"bpf": 321, "io_uring_setup": 425},
        "aarch64": {"bpf": 280, "io_uring_setup": 425},
        "arm64": {"bpf": 280, "io_uring_setup": 425},
        "riscv64": {"bpf": 280, "io_uring_setup": 425},
        "s390x": {"bpf": 351, "io_uring_setup": 425},
        "ppc64le": {"bpf": 361, "io_uring_setup": 425},
    }
    return table.get(arch, {}).get(name)


def _verify_bpf(finding: Finding, ctx: VerificationContext) -> Verification:
    if finding.id == "EW-KERN-003" and finding.severity == Severity.INFO:
        return _verification(
            VerificationStatus.UNSUPPORTED,
            "configuration observation",
            "The kernel reports that unprivileged eBPF is restricted",
        )
    number = _syscall_number("bpf")
    if number is None:
        return _verification(VerificationStatus.UNSUPPORTED, "BPF_MAP_CREATE", "Unsupported architecture")
    # union bpf_attr for BPF_MAP_CREATE: type, key size, value size, max entries.
    attr = (ctypes.c_ubyte * 144)()
    words = ctypes.cast(attr, ctypes.POINTER(ctypes.c_uint32))
    words[0], words[1], words[2], words[3] = 1, 4, 4, 1
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.syscall(number, 0, ctypes.byref(attr), ctypes.sizeof(attr))
    if fd >= 0:
        os.close(fd)
        return _verification(
            VerificationStatus.CONFIRMED,
            "BPF_MAP_CREATE",
            "The current task created an eBPF hash map and the descriptor was closed",
            "ebpf-verifier-exploit",
            False,
        )
    err = ctypes.get_errno()
    return _verification(VerificationStatus.REJECTED, "BPF_MAP_CREATE", os.strerror(err))


def _verify_io_uring(_: Finding, ctx: VerificationContext) -> Verification:
    number = _syscall_number("io_uring_setup")
    if number is None:
        return _verification(VerificationStatus.UNSUPPORTED, "io_uring_setup", "Unsupported architecture")
    params = (ctypes.c_ubyte * 120)()
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.syscall(number, 1, ctypes.byref(params))
    if fd >= 0:
        os.close(fd)
        return _verification(
            VerificationStatus.UNKNOWN,
            "io_uring_setup",
            "io_uring is reachable, but a backported fix cannot be ruled out without the CVE exploit",
            "io-uring-uaf",
            False,
        )
    err = ctypes.get_errno()
    status = VerificationStatus.REJECTED if err in (errno.EPERM, errno.EACCES, errno.ENOSYS) else VerificationStatus.UNKNOWN
    return _verification(status, "io_uring_setup", os.strerror(err), "io-uring-uaf", False)


def _exploit_dirty_pipe(_: Finding, ctx: VerificationContext) -> Verification:
    if ctx.mode != "exploit":
        return _verification(
            VerificationStatus.UNKNOWN,
            "Dirty Pipe applicability",
            "Run exploit validation to test page-cache overwrite without changing host files",
            "dirty-pipe-page-cache-write",
            False,
        )
    fd, path = tempfile.mkstemp(prefix=".escapewatch-dirtypipe-", dir="/tmp")
    read_fd = -1
    pipe_r = -1
    pipe_w = -1
    try:
        original = b"A" * 4096
        os.write(fd, original)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.chmod(path, 0o444)
        read_fd = os.open(path, os.O_RDONLY)
        pipe_r, pipe_w = os.pipe()
        capacity = fcntl.fcntl(pipe_w, fcntl.F_GETPIPE_SZ)
        remaining = capacity
        block = b"x" * 4096
        while remaining:
            remaining -= os.write(pipe_w, block[:min(remaining, len(block))])
        remaining = capacity
        while remaining:
            remaining -= len(os.read(pipe_r, min(remaining, len(block))))

        target_offset = ctypes.c_longlong(1)
        libc = ctypes.CDLL(None, use_errno=True)
        moved = libc.splice(
            read_fd, ctypes.byref(target_offset), pipe_w, None, 1, 0
        )
        if moved != 1:
            err = ctypes.get_errno()
            return _verification(
                VerificationStatus.REJECTED,
                "Dirty Pipe splice/write proof",
                f"splice failed: {os.strerror(err)}",
                "dirty-pipe-page-cache-write",
                True,
            )
        os.write(pipe_w, b"Z")
        with open(path, "rb") as proof:
            proof.seek(2)
            changed = proof.read(1) == b"Z"
        return _verification(
            VerificationStatus.CONFIRMED if changed else VerificationStatus.REJECTED,
            "Dirty Pipe splice/write proof",
            (
                "Read-only file page cache changed through an O_RDONLY descriptor"
                if changed else "Read-only file was unchanged; kernel blocked the primitive"
            ),
            "dirty-pipe-page-cache-write",
            True,
        )
    except OSError as exc:
        return _verification(
            VerificationStatus.REJECTED,
            "Dirty Pipe splice/write proof",
            str(exc),
            "dirty-pipe-page-cache-write",
            True,
        )
    finally:
        for open_fd in (fd, read_fd, pipe_r, pipe_w):
            if open_fd >= 0:
                try:
                    os.close(open_fd)
                except OSError:
                    pass
        try:
            os.unlink(path)
        except OSError:
            pass


def _kube_namespace() -> str:
    try:
        with open("/var/run/secrets/kubernetes.io/serviceaccount/namespace") as f:
            return f.read().strip() or "default"
    except OSError:
        return "default"


def _verify_kube(finding: Finding, ctx: VerificationContext) -> Verification:
    # Cluster-admin, nodes/proxy, secrets, and ephemeral-container findings were
    # already confirmed by exact SelfSubjectAccessReview requests in the check.
    if finding.id == "EW-K8S-005" and finding.severity == Severity.INFO:
        return _verification(
            VerificationStatus.UNSUPPORTED,
            "SelfSubjectRulesReview",
            "The rules listing succeeded, but no dangerous operation was identified",
        )
    if finding.id in {"EW-K8S-005", "EW-K8S-005-SECRETS-READ", "EW-K8S-006", "EW-K8S-008"}:
        return _verification(
            VerificationStatus.CONFIRMED,
            "SelfSubjectAccessReview",
            "The API server authorized the exact operation",
            "kubernetes-api-operation",
            False,
        )
    if finding.id != "EW-K8S-005-PODS-CREATE":
        return _verification(
            VerificationStatus.UNSUPPORTED,
            "configuration observation",
            "This finding is not independently exploitable without another privilege",
        )
    namespace = _kube_namespace()
    if ctx.mode == "exploit":
        result = exploit_kubernetes_host_write(
            namespace,
            ctx.exploit_image,
            max(60, ctx.timeout),
            ctx.payload_command,
        )
        return _verification(
            VerificationStatus.CONFIRMED if result.worked else VerificationStatus.REJECTED,
            "disposable privileged hostPath Pod",
            result.detail,
            "kubernetes-privileged-pod-host-write",
            True,
        )
    result = verify_kubernetes_privileged_pod_admission(namespace, timeout=ctx.timeout)
    return _verification(
        VerificationStatus.UNKNOWN if result.worked else VerificationStatus.REJECTED,
        "API dryRun=All privileged hostPath Pod",
        (
            result.detail + "; scheduling and node-side execution were not exercised"
            if result.worked else result.detail
        ),
        "kubernetes-privileged-pod-host-write",
        False,
    )


def _aws_credentials_reachable(timeout: float) -> tuple[bool, str]:
    base = "http://169.254.169.254"
    token = ""
    put = urllib.request.Request(
        base + "/latest/api/token",
        data=b"",
        headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"},
        method="PUT",
    )
    try:
        with urllib.request.urlopen(put, timeout=timeout) as response:
            token = response.read().decode().strip()
    except (urllib.error.URLError, urllib.error.HTTPError, OSError):
        pass
    headers = {"X-aws-ec2-metadata-token": token} if token else {}
    try:
        request = urllib.request.Request(
            base + "/latest/meta-data/iam/security-credentials/", headers=headers
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            role = response.read().decode().strip().splitlines()[0]
        request = urllib.request.Request(
            base + "/latest/meta-data/iam/security-credentials/" + urllib.parse.quote(role),
            headers=headers,
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(65536)
    except (urllib.error.URLError, urllib.error.HTTPError, OSError, IndexError):
        return False, "No AWS IAM role credentials were retrievable"
    worked = all(key in body for key in (b"AccessKeyId", b"SecretAccessKey", b"Token"))
    return worked, f"AWS IAM role '{role}' credential document was {'available' if worked else 'not available'}"


def _gcp_credentials_reachable(timeout: float) -> tuple[bool, str]:
    gcp = urllib.request.Request(
        "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token",
        headers={"Metadata-Flavor": "Google"},
    )
    try:
        with urllib.request.urlopen(gcp, timeout=timeout) as response:
            body = response.read(65536)
        if b"access_token" in body:
            return True, "GCP default service-account OAuth credential document was available"
    except (urllib.error.URLError, urllib.error.HTTPError, OSError):
        pass

    return False, "No GCP service-account credential was retrievable"


def _azure_credentials_reachable(timeout: float) -> tuple[bool, str]:

    azure_url = (
        "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01"
        "&resource=https%3A%2F%2Fmanagement.azure.com%2F"
    )
    azure = urllib.request.Request(azure_url, headers={"Metadata": "true"})
    try:
        with urllib.request.urlopen(azure, timeout=timeout) as response:
            body = response.read(65536)
        if b"access_token" in body:
            return True, "Azure managed-identity OAuth credential document was available"
    except (urllib.error.URLError, urllib.error.HTTPError, OSError):
        pass

    return False, "No Azure managed-identity credential was retrievable"


def _ecs_credentials_reachable(timeout: float) -> tuple[bool, str]:

    relative = os.environ.get("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "")
    if relative.startswith("/"):
        request = urllib.request.Request("http://169.254.170.2" + relative)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                body = response.read(65536)
            if all(key in body for key in (b"AccessKeyId", b"SecretAccessKey", b"Token")):
                return True, "AWS ECS task-role credential document was available"
        except (urllib.error.URLError, urllib.error.HTTPError, OSError):
            pass
    return False, "No AWS ECS task-role credential was retrievable"


def _cloud_endpoint(finding: Finding) -> str:
    match = re.search(r"(?:at |endpoint reachable: )(\d{1,3}(?:\.\d{1,3}){3})", finding.evidence)
    return match.group(1) if match else ""


def _verify_cloud(finding: Finding, ctx: VerificationContext) -> Verification:
    # IMDSv2 enforcement is a confirmed hardening observation, not an
    # exploitable finding. Do not turn it into credential access merely because
    # a token-authenticated role exists.
    if finding.id == "EW-CLOUD-002" and finding.severity == Severity.INFO:
        return _verification(
            VerificationStatus.UNSUPPORTED,
            "configuration observation",
            "IMDSv2 enforcement is not a standalone exploit",
        )

    endpoint = _cloud_endpoint(finding)
    probes = []
    if finding.id == "EW-CLOUD-002":
        probes = [("AWS IAM role credential retrieval", _aws_credentials_reachable)]
    elif endpoint == "169.254.169.254":
        probes = [
            ("AWS IAM role credential retrieval", _aws_credentials_reachable),
            ("GCP service-account credential retrieval", _gcp_credentials_reachable),
            ("Azure managed-identity credential retrieval", _azure_credentials_reachable),
        ]
    elif endpoint == "169.254.170.2":
        probes = [("AWS ECS task-role credential retrieval", _ecs_credentials_reachable)]
    elif endpoint == "100.100.100.200":
        return _verification(
            VerificationStatus.UNKNOWN,
            "Alibaba metadata credential retrieval",
            "Alibaba credential retrieval is not implemented; endpoint reachability remains a candidate",
            "alibaba-metadata-credential-access",
        )
    else:
        return _verification(
            VerificationStatus.UNKNOWN,
            "cloud metadata credential retrieval",
            "No metadata endpoint was present in the finding evidence",
        )

    details = []
    for method, probe in probes:
        worked, detail = probe(ctx.timeout)
        details.append(detail)
        if worked:
            return _verification(
                VerificationStatus.CONFIRMED,
                method,
                detail,
                "cloud-metadata-credential-access",
                False,
            )
    return _verification(
        VerificationStatus.REJECTED,
        probes[0][0],
        "; ".join(details),
        "cloud-metadata-credential-access",
        False,
    )


def verify_finding(finding: Finding, ctx: VerificationContext) -> Verification:
    if finding.id in {"EW-FS-001"} or finding.id.startswith("EW-SOCK-001"):
        return _verify_socket(finding, ctx)
    if finding.id == "EW-FS-008" and finding.severity == Severity.INFO:
        return _verification(
            VerificationStatus.UNSUPPORTED,
            "configuration observation",
            "cgroup v2 has no release_agent escape primitive",
        )
    if finding.id in {"EW-FS-004", "EW-FS-005", "EW-FS-008", "EW-FS-011", "EW-CHAIN-002"}:
        return _verify_kernel_write(finding, ctx)
    if finding.id in {"EW-FS-002", "EW-FS-003", "EW-FS-007", "EW-FS-010"}:
        return _verify_external_mount(finding, ctx)
    if finding.id == "EW-FS-009":
        return _verify_log_symlink(finding, ctx)
    if finding.id == "EW-CHAIN-001":
        return _verify_process_injection(finding, ctx)
    if finding.id in {"EW-SOCK-004", "EW-CHAIN-003"}:
        return _verify_abstract_socket(finding, ctx)
    if finding.id in {"EW-PRIV-012", "EW-KERN-003"}:
        return _verify_bpf(finding, ctx)
    if finding.id == "EW-KERN-004":
        return _verify_io_uring(finding, ctx)
    if finding.id == "EW-KERN-001":
        return _exploit_dirty_pipe(finding, ctx)
    if finding.id.startswith("EW-K8S-"):
        return _verify_kube(finding, ctx)
    if finding.id.startswith("EW-CLOUD-"):
        return _verify_cloud(finding, ctx)
    if finding.id.startswith(("EW-RT-", "EW-KERN-002")):
        return _verification(
            VerificationStatus.UNKNOWN,
            "CVE applicability",
            "No end-to-end CVE exploit is bundled for this kernel/runtime/architecture combination",
        )
    return _verification(
        VerificationStatus.UNSUPPORTED,
        "prerequisite/configuration observation",
        "The finding is not a standalone exploit and must be correlated into a verified chain",
    )


def verify_findings(
    findings: list[Finding], ctx: VerificationContext, only_ids: set[str] | None = None
) -> None:
    cache: dict[str, Verification] = {}
    for finding in findings:
        if only_ids and finding.id not in only_ids:
            continue
        key = ""
        if finding.id == "EW-FS-001" or finding.id.startswith("EW-SOCK-001"):
            path = _evidence_path(finding.evidence)
            key = f"runtime-socket:{path}:{ctx.mode}:{ctx.exploit_image}:{ctx.payload_command}"
        elif finding.id.startswith("EW-CLOUD-"):
            key = f"cloud:{finding.id}:{finding.severity.value}:{_cloud_endpoint(finding)}"
        if key and key in cache:
            finding.verification = cache[key]
            continue
        finding.verification = verify_finding(finding, ctx)
        if key:
            cache[key] = finding.verification
