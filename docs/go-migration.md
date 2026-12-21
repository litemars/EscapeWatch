# Python-to-Go migration

Per the roadmap, EscapeWatch is migrating from Python to Go. Go is the target
implementation; the Python package under `src/escapewatch/` is retained as the
**behavioral reference** until the migration gates are met, and is not removed
in this phase.

## Why Go

A single statically linked binary runs in distroless/scratch images with no
Python, shell, or package manager on the target. The default build disables CGO
so the binary is portable across AMD64 and ARM64. The core uses only the Go
standard library (no third-party dependencies) so it builds offline.

## Status: core + privileges, namespaces, filesystem, sockets, kernel, runtime versions, secrets, chains, Kubernetes, and the Kubernetes API

This phase establishes the Go core and ports the privilege, namespace,
filesystem, runtime-socket, kernel, runtime-version, secrets-exposure,
attack-chain, Kubernetes-local, and authenticated Kubernetes-API checks. It is
not yet the full catalog.

Implemented:

- `internal/findings` — severity, confidence, category, **finding state**, and
  scoring, identical in semantics to the Python `models.py` (weights,
  multipliers, state derivation, grade with `U` for incomplete runs).
- `internal/evidence` — a read-only `Source` (`ReadFile`, `Exists`, `ReadLink`,
  `ListDir`, `IsWritable`, `IsReadable`, `IsSocket`) with a real `OSSource` and a
  fixture `MapSource`, plus the `AccessProfile` every check declares before
  running. `IsWritable`/`IsReadable` use `access(2)` and `IsSocket` uses `lstat`
  — permission and file-type metadata only; none opens, writes, connects, or
  reads contents, so the read-only and data-minimization contract holds.
- `internal/evidence` also defines `Prober` — the bounded network surface for
  the active mode: `TCPReachable` (connect-and-close, no payload) and
  `HTTPGetStatus` (short timeout, no redirects, 8 KiB body cap). The real
  `OSProber` is created by the evaluator **only** when `--active` is set and is
  passed to checks via `Context.Prober`; a local-only run leaves it nil, so no
  check can make a network call by default. A fixture `MapProber` drives the
  active checks in tests. The interface is deliberately minimal: no write, no
  arbitrary request builder, no credential retrieval.
- `internal/kube` — the authenticated Kubernetes API client for the active mode.
  `Client` exposes only read-and-authorization operations: `RulesReview`
  (`SelfSubjectRulesReview`) and `AccessReview` (`SelfSubjectAccessReview`), both
  non-persistent authorization queries, never the operation they describe, plus
  `ListWebhooks` — a read-only `GET`/`LIST` of admission webhook configurations.
  The
  real `RealClient` reads the ServiceAccount token, CA, and namespace from
  `/var/run/secrets/kubernetes.io/serviceaccount`, pins TLS to that CA (min
  1.2, no redirects, 5 s timeout, 1 MiB body cap), and is built by the evaluator
  **only** when `--active` is set and `KUBERNETES_SERVICE_HOST` is present;
  otherwise `Context.Kube` is nil and every check nil-checks it. A fixture
  `FakeClient` drives the RBAC and webhook checks in tests. The surface is
  confined to `GET`/`LIST` reads and `POST`ed SelfSubject* reviews — no
  `create`/`update`/`delete` of real objects, no `dryRun`, no credential
  retrieval — matching the safety contract's permitted API use (GET/LIST plus the
  two non-persistent authorization reviews).
- `internal/discovery` — read-only environment detection.
- `internal/checks` — the `Check` contract and the 45 ported checks wired into
  `Default()`:
  - Privileges (`privileges.go`): `EW-PRIV-001/002/003/011/012` capabilities
    (CapEff bitmask parse, host-scope severity, dangerous/critical subsets),
    `EW-PRIV-004/005` seccomp state (mode 2 filter is treated as the default and
    yields no finding, matching Python), `EW-PRIV-006` AppArmor unconfined,
    `EW-PRIV-007` SELinux, `EW-PRIV-008` running as root, `EW-PRIV-009`
    NoNewPrivs, `EW-PRIV-010` ambient capabilities (CapAmb parse — Medium when
    the set intersects the dangerous caps, Low otherwise, since ambient caps are
    inherited across `execve()` by every child process).
  - Namespaces (`namespaces.go`/`procns.go`): `EW-NS-001` host PID (inode
    compare with kernel-thread guard), `EW-NS-002` host network (inode plus
    interface/veth fallback), `EW-NS-003` host IPC (+`/dev/shm` fallback),
    `EW-NS-004` host UTS, `EW-NS-005` user-namespace absence (uid_map initial
    root).
  - Filesystem (`filesystem.go`/`mounts.go`): `EW-FS-001` runtime socket
    mounted (metadata only, never connects), `EW-FS-002` host root filesystem
    mounted, `EW-FS-003` sensitive host path mounted (mountinfo source-root
    aware, so runtime plumbing and kernel masks are not false positives),
    `EW-FS-004` writable cgroup paths, `EW-FS-005` writable dangerous /proc/sys
    entries, `EW-FS-006` writable root filesystem, `EW-FS-007` whole-disk
    block-device mount, `EW-FS-008` cgroup v1 release_agent (or v2
    control-present), `EW-FS-010` writable host bind-mount (SUID-planting
    vector, severity keyed to host-root user-namespace mapping), `EW-FS-012`
    unsafe sysctl values. Writability throughout is an `access(2)` metadata
    check gated by the backing mount's read-only flag.
  - Runtime sockets (`sockets.go`): `EW-SOCK-001` known runtime UNIX sockets
    and `EW-SOCK-002` other-socket inventory (bounded read-only directory walk;
    socket-type and writability are `lstat`/`access(2)` metadata, never a
    connect), `EW-SOCK-004` dangerous abstract sockets in `/proc/net/unix`
    (CVE-2020-15257).
  - Kernel (`kernel.go`): `EW-KERN-001` Dirty Pipe (CVE-2022-0847),
    `EW-KERN-002` GameOver(lay) (CVE-2023-0386, gated on overlay mount +
    unprivileged user namespaces), `EW-KERN-003` unprivileged eBPF posture,
    `EW-KERN-004` io_uring UAF (CVE-2023-6817 / CVE-2024-0582) — all from
    version/sysctl evidence, so they stay `potential-exposure`; no exploit
    primitive is run.
  - Runtime versions (`runtime_versions.go`): `EW-RT-001`/`EW-RT-002` runc
    (CVE-2024-21626; the 2025 mount-race trinity), `EW-RT-003` containerd
    (CVE-2020-15257, escalated to Critical when host networking is shared),
    `EW-RT-004` CRI-O (CVE-2022-0811 cr8escape), `EW-RT-005` BuildKit (Leaky
    Vessels), `EW-RT-006`/`EW-RT-007` runc (CVE-2019-5736; CVE-2021-30465). The
    version is read from `/proc/<pid>/exe`, `/proc/<pid>/cmdline`, and a
    runtime-named scan of the binary — the port **drops the Python reference's
    `exe --version` subprocess call**, because host command execution is
    forbidden by the safety contract. Runtime processes are only visible when
    the host PID namespace is shared (the `/proc/2` kthreadd gate). A detected
    runtime whose version cannot be read is reported as explicit `inconclusive`,
    not a derived state, per the evidence model.
  - Secrets exposure (`secrets.go`): `EW-SECRET-001` sensitive environment
    variables (read from `/proc/self/environ`; only key names are reported,
    never values), `EW-SECRET-002` accessible mounted secret files/directories
    (existence + `IsReadable` metadata, never reading secret contents),
    `EW-SECRET-003` secrets visible in other processes' environments (reports
    PIDs only).
  - Attack chains (`chains.go`): `EW-CHAIN-001` CAP_SYS_PTRACE + host-PID
    visibility, `EW-CHAIN-002` CAP_SYS_ADMIN + writable cgroup v1 release_agent,
    `EW-CHAIN-003` host networking + UID 0 + containerd-shim abstract socket
    (CVE-2020-15257). Each correlates co-occurring local evidence and reports
    the observed preconditions — it never attaches to a process, writes a
    control file, or connects to the socket.
  - Kubernetes (`kubernetes.go`, `sa_token.go`): `EW-K8S-001` ServiceAccount
    token — local read, JWT decoded locally with the token value redacted,
    not-applicable off-cluster (this consolidates the reference's EW-K8S-001 +
    EW-K8S-002 decoded-claims finding into one); `EW-K8S-004` credential-bearing
    kubeconfig files — reads a candidate only to confirm credential markers and
    reports the path, never the contents.
  - Cloud metadata (`cloud.go`, **active mode**): `EW-CLOUD-001` metadata
    endpoint reachability and `EW-CLOUD-002` AWS IMDSv1/v2 posture. These are the
    first `--active` checks: they use `Context.Prober` to test reachability and
    an unauthenticated GET of the metadata **index** only (status 200 → IMDSv1,
    401/403 → IMDSv2). No credential path is ever requested, per the safety
    contract.
  - Kubernetes API (`k8s_api.go`, **active mode**): `EW-K8S-003` API-server
    reachability (a `Context.Prober` TCP probe to `KUBERNETES_SERVICE_HOST`), and
    `EW-K8S-005`/`006`/`008` RBAC enumeration via `Context.Kube`. The RBAC check
    enumerates the identity's effective rules with `SelfSubjectRulesReview`, then
    **confirms** each high-impact candidate with a `SelfSubjectAccessReview`
    before reporting — so a broad or incomplete rules review never inflates a
    finding. It reports `EW-K8S-006` for `nodes/proxy` access (Kubelet-proxy RCE),
    `EW-K8S-008` for `pods/ephemeralcontainers` writes (debug-container RCE),
    `EW-K8S-005` for confirmed cluster-admin-equivalent wildcard rights, the
    `EW-K8S-005-SECRETS-READ`/`-PODS-CREATE`/`-SENSITIVE-WRITE`/`-WILDCARD-VERBS`
    variants for narrower escalation primitives, and an informational
    `EW-K8S-005` summary when nothing dangerous is confirmed. Every verb/resource
    tuple and severity is ported from the Python reference; the check performs
    only authorization queries, never the operations themselves. `EW-K8S-007`
    audits admission webhooks via a read-only `GET`/`LIST` of the
    Validating/Mutating configurations: it flags `failurePolicy=Ignore`
    (High/Info by whether a security-relevant validating webhook protects pod
    writes), and `kube-system` namespace or node/system objectSelector exclusions
    on security-relevant webhooks (`-FAILUREPOLICY-IGNORE`,
    `-NS-EXCLUDE-KUBE-SYSTEM`, `-OBJECTSELECTOR-EXCLUDE`).
- `internal/evaluation` — the pipeline: platform/evidence gating, host filter,
  access-profile gating (checks needing `--active` are skipped by default),
  panic isolation, scoring, and grade.
- `internal/output` — deterministic `text`, `json`, and `sarif` renderers; JSON
  matches `schemas/report.schema.json` and carries `schema_version`, and SARIF
  is v2.1.0 with per-rule dedup/merge and `state` result properties.
- `internal/advisories` — the single source of truth for CVE/advisory metadata
  (id, aliases, component, affected/fixed summary, severity, references). The
  `EW-RT-*` and `EW-KERN-*` checks cite it by id via `advisories.Refs(...)`
  instead of inline URL literals, so reference lists cannot drift; it is listable
  on its own with `--advisories`. See [advisories.md](advisories.md).
- `cmd/escapewatch` — the CLI (`--format` terminal/compact/json/sarif,
  `--category`, `--active`, `--ci`, `--fail-on`, `--output`, `--advisories`,
  `--version`) with the same CI exit codes as Python (0 clean, 1 over threshold,
  2 incomplete/unsupported). `--version` reports the in-tree `meta.Version` and
  is overridden at release time by `-X main.version=<tag>`.
- Release pipeline — `.goreleaser.yaml` builds reproducible, CGO-disabled static
  `linux/amd64` + `linux/arm64` archives with SHA-256 checksums, a syft SBOM per
  archive, and a keyless cosign signature over the checksum manifest;
  `.github/workflows/release.yml` runs it on a version tag (gated on `go vet` +
  `go test`) and adds build-provenance attestations, and `ci.yml` runs
  fmt/vet/test/cross-compile on pushes and PRs. See [releasing.md](releasing.md).

With `EW-K8S-007` and `EW-PRIV-010` ported, the advisory catalog centralized,
and the signed release pipeline in place, the Go migration is feature-complete
against the Python reference (modulo the deliberately deferred checks below).

Checks from the Python reference that are **deliberately deferred**:

- `EW-FS-009` (`/var/log` symlink-escape) — a bounded recursive directory walk,
  Kubernetes-only; portable over `ListDir`/`ReadLink` but not yet ported.
- `EW-FS-011` (`/proc/1/mem` writable) — the Python reference detects this by
  opening the file `O_WRONLY`. The read-only safety contract forbids open-probes
  ("opening devices, or executing escape probes"), and an `access(2)`-based
  substitute has materially different reliability for `/proc/*/mem` (whose write
  permission is enforced at write time, not at `open`). Re-expressing this
  finding within the contract is a product decision, not an implementation
  detail, so it is held rather than silently weakened.
- `EW-SOCK-003` (localhost management-port fingerprinting) — the Python version
  opens TCP connections to runtime/API ports (Docker 2375, kubelet 10250, etc.)
  and sends unauthenticated HTTP requests to fingerprint the service. That is an
  active probe beyond the `--active` envelope the safety contract defines
  (cloud-metadata reachability and Kubernetes `GET`/`LIST` + authorization
  reviews). Whether active TCP service fingerprinting belongs in `--active` is a
  product decision, so this check is held.

## Compatibility and parity

The migration is compatibility-led: check identifiers, finding semantics, JSON
field names, finding states, and exit-code behavior are preserved. The Go JSON
and the Python JSON describe the same contract (`schema_version` 1.0.0). One
cosmetic difference: Go's JSON encoder prints whole-number floats without a
trailing `.0` (e.g. `40` vs `40.0`); values are equal, so differential checks
should compare parsed numbers, not bytes.

## Build, test, run

```bash
# Build a static binary (needs the Go toolchain installed)
make go-build        # -> dist/escapewatch  (CGO disabled)

# Unit + differential tests
make go-test

# Static analysis
make go-vet

# Cross-compile for the supported platforms
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o dist/escapewatch-linux-amd64 ./cmd/escapewatch
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o dist/escapewatch-linux-arm64 ./cmd/escapewatch
```

## Differential testing

Checks consume an injectable `evidence.Source`, so the same captured evidence
can drive both implementations. `MapSource` fixtures in the Go tests mirror the
Python golden scenarios; as the catalog grows, captured `/proc` and API
fixtures under `testdata/` feed both the Go tests and the Python differential
suite, and the two outputs are compared field by field.
