# Verification and exploit coverage

Run one validator with:

```bash
escapewatch --verify safe --verify-id EW-CHAIN-001
```

Run a disposable exploit proof with:

```bash
escapewatch --verify exploit --verify-id EW-FS-001 --confirmed-only \
  --allow-mutating-exploits --exploit-image busybox:1.36
```

The exploit image must provide `/bin/sh`. Docker proofs require the image to
already exist locally. Kubernetes proofs may cause the selected registry image
to be pulled by the node.

For the Docker/Kubernetes proofs, `--payload-command '<COMMAND>'` executes the
command through the mounted host root after the marker test. Use
`--verify-timeout` to keep a long-running shell session open.

## Coverage

| Findings | Safe proof | Exploit proof |
|---|---|---|
| `EW-FS-001`, `EW-SOCK-001` Docker socket | Engine API request; intentionally remains `unknown` because a socket proxy may deny create | Privileged disposable container must show UID 0 in the initial user namespace, bind-mounts node `/`, creates/verifies/removes a node marker, then is deleted |
| `EW-FS-002`, `EW-FS-003`, `EW-FS-007` | Reads the mount after source-root correlation | Creates/verifies/removes a random marker on a writable external mount |
| `EW-FS-010` | Confirms external mount access and host UID mapping from the check | Creates a root-owned SUID marker, verifies the SUID bit, and removes it |
| `EW-FS-004`, `EW-FS-005`, `EW-FS-008`, `EW-FS-011` | Opens the exact kernel interface with `O_WRONLY`, exercising its LSM/DAC permission check | No fake code-execution claim is made; the verified write primitive is returned |
| `EW-CHAIN-001` | Reads one byte from a node process using `process_vm_readv`; remains `unknown` because write and execution control were not exercised | Writes that same byte back with `process_vm_writev`, proving cross-boundary process-memory write without changing its value |
| `EW-SOCK-004` | Connects to the abstract runtime socket, confirming socket reachability | No TTRPC command-execution proof is currently bundled |
| `EW-CHAIN-003` | Connects to the abstract shim socket; remains `unknown` because no TTRPC operation was exercised | Remains `unknown` until a TTRPC command-execution proof is available |
| `EW-K8S-005`, secret-read, `EW-K8S-006`, `EW-K8S-008` | Exact `SelfSubjectAccessReview` request tuple | The authorized API primitive itself is deterministic; no unrelated cluster state is changed |
| `EW-K8S-005-PODS-CREATE` | Privileged `hostPath: /` Pod with `dryRun=All`; remains `unknown` until scheduled | Creates the Pod, requires UID 0 in the initial user namespace, verifies a node marker through logs, removes the marker, and deletes the Pod |
| `EW-CLOUD-001`, IMDSv1 `EW-CLOUD-002` | Retrieves a credential document from the finding's AWS/GCP/Azure/ECS endpoint but never serializes credential values | Same direct credential-access primitive; no cloud API mutation is needed |
| IMDSv2 `EW-CLOUD-002` | `unsupported`: this is a hardening observation rather than an exploit | Not applicable |
| `EW-PRIV-012`, `EW-KERN-003` | Creates and closes a BPF hash map using `bpf(BPF_MAP_CREATE)` | Verifier/CVE code execution is not claimed unless a specific payload is available |
| `EW-KERN-001` Dirty Pipe | Version applicability remains `unknown` in safe mode | Runs the splice/write primitive against a disposable read-only file and removes it; no host file is selected |
| `EW-KERN-004` | Creates and closes an io_uring instance; this only proves syscall reachability | Remains `unknown` until a CVE payload matching the architecture and kernel build runs |
| `EW-RT-*`, `EW-KERN-002` | Version and prerequisite correlation | Remains `unknown`: current upstream version numbers cannot rule out vendor backports, and no universal end-to-end payload exists |
| Seccomp, AppArmor, SELinux, root, `no_new_privs`, service-token, and read-only-rootfs findings | Exact prerequisite observation | `unsupported` as standalone exploits; these are scored as components only when a concrete chain uses them |

`confirmed-only` removes `unknown`, `unsupported`, and rejected candidates from
the report and CI decision. Check failures remain separately visible and cause
CI exit code 2 and an overall `U` grade, so lack of visibility cannot become a
passing assessment.
