# EscapeWatch baseline check inventory

Phase 0 / M1 deliverable: the catalog of checks in the current branch, classified against the defensive, read-only product boundary. **Generated** by `tools/build_inventory.py` — do not edit by hand.

- EscapeWatch version: `0.3.0`  ·  schema `1.0.0`
- Registered check classes: **47**  ·  finding identifiers: **66**

All existing checks are read-only and are preserved; none mutates host, runtime, or cluster state. The *disposition* column records each category's access needs and constraints under the [safety contract](safety-contract.md). Finding states follow the [evidence model](evidence-model.md). Per the roadmap, the Kubernetes gap list and any non-Kubernetes additions require a fresh baseline comparison before implementation.

## runtime-privileges  (`EW-PRIV-*`)

- **Disposition:** preserve — Local /proc + security-module reads.
- **Finding IDs:** `EW-PRIV-001`, `EW-PRIV-002`, `EW-PRIV-003`, `EW-PRIV-004`, `EW-PRIV-005`, `EW-PRIV-006`, `EW-PRIV-007`, `EW-PRIV-008`, `EW-PRIV-009`, `EW-PRIV-010`, `EW-PRIV-011`, `EW-PRIV-012`

| Check | Module | Description |
|---|---|---|
| `apparmor-profile` | `privileges` | Checks AppArmor profile enforcement |
| `no-new-privileges` | `privileges` | Checks no_new_privs flag |
| `privileged-container` | `privileges` | Checks for privileged container indicators |
| `root-user` | `privileges` | Checks if running as root (UID 0) |
| `seccomp-profile` | `privileges` | Checks seccomp filtering status |
| `selinux-status` | `privileges` | Checks SELinux enforcement indicators |

## filesystem-mounts  (`EW-FS-*`)

- **Disposition:** preserve — Local mount/device/cgroup metadata reads.
- **Finding IDs:** `EW-FS-001`, `EW-FS-002`, `EW-FS-003`, `EW-FS-004`, `EW-FS-005`, `EW-FS-006`, `EW-FS-007`, `EW-FS-008`, `EW-FS-009`, `EW-FS-010`, `EW-FS-011`, `EW-FS-012`

| Check | Module | Description |
|---|---|---|
| `cgroup-v1-release-agent` | `filesystem` | Checks for writable cgroup v1 release_agent files |
| `device-mounts` | `filesystem` | Checks for suspicious whole-disk block-device mounts |
| `docker-socket` | `filesystem` | Checks for mounted container runtime sockets |
| `proc-mem-writable` | `filesystem` | Checks if /proc/1/mem is writable |
| `read-only-rootfs` | `filesystem` | Checks for read-only root filesystem |
| `sensitive-mounts` | `filesystem` | Checks for sensitive host path mounts |
| `var-log-symlink-escape` | `filesystem` | Checks /var/log for symlinks that escape the mount root |
| `writable-cgroup` | `filesystem` | Checks for writable cgroup paths |
| `writable-host-bind-mount` | `filesystem` | Checks for writable host bind-mounts (SUID-planting vector) |
| `writable-proc-sys` | `filesystem` | Checks for writable /proc/sys entries and unsafe sysctl values |

## namespaces  (`EW-NS-*`)

- **Disposition:** preserve — Local namespace + uid_map reads.
- **Finding IDs:** `EW-NS-001`, `EW-NS-002`, `EW-NS-003`, `EW-NS-004`, `EW-NS-005`

| Check | Module | Description |
|---|---|---|
| `host-ipc` | `namespaces` | Checks for host IPC namespace sharing |
| `host-network` | `namespaces` | Checks for host network namespace sharing |
| `host-pid` | `namespaces` | Checks for host PID namespace sharing |
| `host-uts` | `namespaces` | Checks for host UTS namespace sharing |
| `user-namespace-absence` | `namespaces` | Checks for user namespace remapping (container UID 0 != host UID 0) |

## kubernetes  (`EW-K8S-*`)

- **Disposition:** preserve (read-only active) — GET/LIST + non-persistent SelfSubject*Review under --active.
- **Finding IDs:** `EW-K8S-001`, `EW-K8S-002`, `EW-K8S-003`, `EW-K8S-004`, `EW-K8S-005`, `EW-K8S-005-PODS-CREATE`, `EW-K8S-005-SECRETS-READ`, `EW-K8S-005-SENSITIVE-WRITE`, `EW-K8S-005-WILDCARD-VERBS`, `EW-K8S-006`, `EW-K8S-007-FAILUREPOLICY-IGNORE`, `EW-K8S-007-NS-EXCLUDE-KUBE-SYSTEM`, `EW-K8S-007-OBJECTSELECTOR-EXCLUDE`, `EW-K8S-008`

| Check | Module | Description |
|---|---|---|
| `k8s-admission-webhook-failurepolicy` | `kubernetes` | Audits admission webhook failurePolicy and selectors |
| `k8s-api-reachability` | `kubernetes` | Checks Kubernetes API server reachability |
| `k8s-kubeconfig` | `kubernetes` | Checks for mounted kubeconfig files |
| `k8s-selfsubject-rules` | `kubernetes` | Queries SelfSubjectRulesReview to enumerate effective RBAC |
| `k8s-service-account-token` | `kubernetes` | Checks for mounted Kubernetes service account tokens |

## cloud-metadata  (`EW-CLOUD-*`)

- **Disposition:** preserve (read-only active) — Endpoint reachability under --active; never retrieves credentials.
- **Finding IDs:** `EW-CLOUD-001`, `EW-CLOUD-002`

| Check | Module | Description |
|---|---|---|
| `cloud-metadata` | `cloud` | Checks cloud metadata endpoint reachability |

## runtime-sockets  (`EW-SOCK-*`)

- **Disposition:** preserve — Socket metadata only; never connects to issue control requests.
- **Finding IDs:** `EW-SOCK-001`, `EW-SOCK-002`, `EW-SOCK-003`, `EW-SOCK-004`

| Check | Module | Description |
|---|---|---|
| `abstract-socket-scan` | `sockets` | Scans /proc/net/unix for dangerous abstract sockets |
| `dangerous-ports` | `sockets` | Checks for dangerous localhost-exposed ports |
| `unix-socket-discovery` | `sockets` | Discovers UNIX sockets and identifies runtime sockets |

## secrets-exposure  (`EW-SECRET-*`)

- **Disposition:** preserve — Redacted env/mount inspection.
- **Finding IDs:** `EW-SECRET-001`, `EW-SECRET-002`, `EW-SECRET-003`

| Check | Module | Description |
|---|---|---|
| `env-secrets` | `cloud` | Checks for secrets in environment variables |
| `mounted-secrets` | `cloud` | Checks for mounted secret files |
| `proc-environ-secrets` | `cloud` | Checks /proc/*/environ for secrets (redacted) |

## runtime-versions  (`EW-RT-*`)

- **Disposition:** preserve (potential-exposure only) — Version fingerprint; must stay potential-exposure (backports).
- **Finding IDs:** `EW-RT-001`, `EW-RT-002`, `EW-RT-003`, `EW-RT-004`, `EW-RT-005`, `EW-RT-006`, `EW-RT-007`

| Check | Module | Description |
|---|---|---|
| `buildkit-leaky-vessels` | `runtime_versions` | Checks for BuildKit < 0.12.5 (Leaky Vessels) |
| `containerd-cve-2020-15257` | `runtime_versions` | Checks for containerd vulnerable to CVE-2020-15257 |
| `crio-cve-2022-0811` | `runtime_versions` | Checks for CRI-O vulnerable to CVE-2022-0811 (cr8escape) |
| `runc-cve-2019-5736` | `runtime_versions` | Checks for runc < 1.0.0-rc7 (CVE-2019-5736) |
| `runc-cve-2021-30465` | `runtime_versions` | Checks for runc < 1.0.1 (CVE-2021-30465) |
| `runc-cve-2024-21626` | `runtime_versions` | Checks for runc < 1.1.12 (CVE-2024-21626) |
| `runc-cve-2025-trinity` | `runtime_versions` | Checks for runc vulnerable to CVE-2025-31133 / 52565 / 52881 |

## kernel-vulns  (`EW-KERN-*`)

- **Disposition:** preserve (potential-exposure only) — Version/config advisory; must stay potential-exposure.
- **Finding IDs:** `EW-KERN-001`, `EW-KERN-002`, `EW-KERN-003`, `EW-KERN-004`

| Check | Module | Description |
|---|---|---|
| `kernel-dirty-pipe` | `kernel` | Checks for kernel vulnerable to CVE-2022-0847 (Dirty Pipe) |
| `kernel-io-uring-uaf` | `kernel` | Checks for kernel vulnerable to io_uring UAF (CVE-2023-6817 / CVE-2024-0582) |
| `kernel-overlayfs-gameover` | `kernel` | Checks for kernel vulnerable to GameOver(lay) / CVE-2023-0386 |
| `kernel-unprivileged-bpf` | `kernel` | Checks unprivileged_bpf_disabled sysctl |

## attack-chains  (`EW-CHAIN-*`)

- **Disposition:** preserve — Composite of local observations; scored once.
- **Finding IDs:** `EW-CHAIN-001`, `EW-CHAIN-002`, `EW-CHAIN-003`

| Check | Module | Description |
|---|---|---|
| `chain-hostnet-root-abstract-socket` | `chains` | Detects hostNetwork + UID 0 + containerd-shim abstract socket |
| `chain-ptrace-hostpid` | `chains` | Detects CAP_SYS_PTRACE + hostPID combination |
| `chain-sysadmin-cgroupv1-release-agent` | `chains` | Detects CAP_SYS_ADMIN + writable cgroup v1 release_agent |

