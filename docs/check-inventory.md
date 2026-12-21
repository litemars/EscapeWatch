# EscapeWatch check inventory

The catalog of checks in the Go implementation, classified against the defensive, read-only product boundary. **Generated** by `cmd/gen-inventory` (`make inventory`) — do not edit by hand.

- EscapeWatch version: `0.3.0`  ·  schema `1.0.0`
- Registered checks: **45**  ·  finding identifiers: **62**

All checks are read-only; none mutates host, runtime, or cluster state. The *disposition* records each category's access needs and constraints under the [safety contract](safety-contract.md). Finding states follow the [evidence model](evidence-model.md).

## runtime-privileges  (`EW-PRIV-*`)

- **Disposition:** preserve — Local /proc + security-module reads.
- **Finding IDs:** `EW-PRIV-001`, `EW-PRIV-002`, `EW-PRIV-003`, `EW-PRIV-004`, `EW-PRIV-005`, `EW-PRIV-006`, `EW-PRIV-007`, `EW-PRIV-008`, `EW-PRIV-009`, `EW-PRIV-010`, `EW-PRIV-011`, `EW-PRIV-012`

| Check | Primary ID |
|---|---|
| `ambient-capabilities` | `EW-PRIV-010` |
| `apparmor-profile` | `EW-PRIV-006` |
| `no-new-privileges` | `EW-PRIV-009` |
| `privileged-container` | `EW-PRIV-001` |
| `root-user` | `EW-PRIV-008` |
| `seccomp-profile` | `EW-PRIV-004` |
| `selinux-status` | `EW-PRIV-007` |

## filesystem-mounts  (`EW-FS-*`)

- **Disposition:** preserve — Local mount/device/cgroup metadata reads.
- **Finding IDs:** `EW-FS-001`, `EW-FS-002`, `EW-FS-003`, `EW-FS-004`, `EW-FS-005`, `EW-FS-006`, `EW-FS-007`, `EW-FS-008`, `EW-FS-010`, `EW-FS-012`

| Check | Primary ID |
|---|---|
| `cgroup-v1-release-agent` | `EW-FS-008` |
| `device-mounts` | `EW-FS-007` |
| `docker-socket` | `EW-FS-001` |
| `read-only-rootfs` | `EW-FS-006` |
| `sensitive-mounts` | `EW-FS-003` |
| `writable-cgroup` | `EW-FS-004` |
| `writable-host-bind-mount` | `EW-FS-010` |
| `writable-proc-sys` | `EW-FS-005` |

## namespaces  (`EW-NS-*`)

- **Disposition:** preserve — Local namespace + uid_map reads.
- **Finding IDs:** `EW-NS-001`, `EW-NS-002`, `EW-NS-003`, `EW-NS-004`, `EW-NS-005`

| Check | Primary ID |
|---|---|
| `host-ipc` | `EW-NS-003` |
| `host-network` | `EW-NS-002` |
| `host-pid` | `EW-NS-001` |
| `host-uts` | `EW-NS-004` |
| `user-namespace-absence` | `EW-NS-005` |

## kubernetes  (`EW-K8S-*`)

- **Disposition:** preserve (read-only active) — GET/LIST + non-persistent SelfSubject*Review under --active.
- **Finding IDs:** `EW-K8S-001`, `EW-K8S-003`, `EW-K8S-004`, `EW-K8S-005`, `EW-K8S-005-PODS-CREATE`, `EW-K8S-005-SECRETS-READ`, `EW-K8S-005-SENSITIVE-WRITE`, `EW-K8S-005-WILDCARD-VERBS`, `EW-K8S-006`, `EW-K8S-007-FAILUREPOLICY-IGNORE`, `EW-K8S-007-NS-EXCLUDE-KUBE-SYSTEM`, `EW-K8S-007-OBJECTSELECTOR-EXCLUDE`, `EW-K8S-008`

| Check | Primary ID |
|---|---|
| `k8s-admission-webhook-failurepolicy` | `EW-K8S-007` |
| `k8s-api-reachability` | `EW-K8S-003` |
| `k8s-kubeconfig` | `EW-K8S-004` |
| `k8s-selfsubject-rules` | `EW-K8S-005` |
| `k8s-service-account-token` | `EW-K8S-001` |

## cloud-metadata  (`EW-CLOUD-*`)

- **Disposition:** preserve (read-only active) — Endpoint reachability under --active; never retrieves credentials.
- **Finding IDs:** `EW-CLOUD-001`, `EW-CLOUD-002`

| Check | Primary ID |
|---|---|
| `cloud-metadata` | `EW-CLOUD-001` |

## runtime-sockets  (`EW-SOCK-*`)

- **Disposition:** preserve — Socket metadata only; never connects to issue control requests.
- **Finding IDs:** `EW-SOCK-001`, `EW-SOCK-002`, `EW-SOCK-004`

| Check | Primary ID |
|---|---|
| `abstract-socket-scan` | `EW-SOCK-004` |
| `unix-socket-discovery` | `EW-SOCK-001` |

## secrets-exposure  (`EW-SECRET-*`)

- **Disposition:** preserve — Redacted env/mount inspection.
- **Finding IDs:** `EW-SECRET-001`, `EW-SECRET-002`, `EW-SECRET-003`

| Check | Primary ID |
|---|---|
| `env-secrets` | `EW-SECRET-001` |
| `mounted-secrets` | `EW-SECRET-002` |
| `proc-environ-secrets` | `EW-SECRET-003` |

## runtime-versions  (`EW-RT-*`)

- **Disposition:** preserve (potential-exposure only) — Version fingerprint; must stay potential-exposure (backports).
- **Finding IDs:** `EW-RT-001`, `EW-RT-002`, `EW-RT-003`, `EW-RT-004`, `EW-RT-005`, `EW-RT-006`, `EW-RT-007`

| Check | Primary ID |
|---|---|
| `buildkit-leaky-vessels` | `EW-RT-005` |
| `containerd-cve-2020-15257` | `EW-RT-003` |
| `crio-cve-2022-0811` | `EW-RT-004` |
| `runc-cve-2019-5736` | `EW-RT-006` |
| `runc-cve-2021-30465` | `EW-RT-007` |
| `runc-cve-2024-21626` | `EW-RT-001` |
| `runc-cve-2025-trinity` | `EW-RT-002` |

## kernel-vulns  (`EW-KERN-*`)

- **Disposition:** preserve (potential-exposure only) — Version/config advisory; must stay potential-exposure.
- **Finding IDs:** `EW-KERN-001`, `EW-KERN-002`, `EW-KERN-003`, `EW-KERN-004`

| Check | Primary ID |
|---|---|
| `kernel-dirty-pipe` | `EW-KERN-001` |
| `kernel-io-uring-uaf` | `EW-KERN-004` |
| `kernel-overlayfs-gameover` | `EW-KERN-002` |
| `kernel-unprivileged-bpf` | `EW-KERN-003` |

## attack-chains  (`EW-CHAIN-*`)

- **Disposition:** preserve — Composite of local observations; scored once.
- **Finding IDs:** `EW-CHAIN-001`, `EW-CHAIN-002`, `EW-CHAIN-003`

| Check | Primary ID |
|---|---|
| `chain-hostnet-root-abstract-socket` | `EW-CHAIN-003` |
| `chain-ptrace-hostpid` | `EW-CHAIN-001` |
| `chain-sysadmin-cgroupv1-release-agent` | `EW-CHAIN-002` |

