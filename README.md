# EscapeWatch

**Defensive container-to-host isolation assessment**

EscapeWatch is a **read-only** security assessment tool. Run inside a container
or Kubernetes pod, it reports the observable evidence about how well the current
workload is isolated from its underlying host or worker node — capabilities,
namespaces, mounts, devices, runtime interfaces, Kubernetes identity, and
kernel/runtime advisory exposure — with remediation guidance.

It answers *which isolation controls are present, which are weakened, and where
the evidence is incomplete.* It is **not** an exploit framework: it never
mutates host, runtime, or cluster state, and it never proves an escape by
performing one.

> **Execution modes.** The default scan is **local-only** and makes no network
> calls — it reads current-process and container metadata. `--active` adds
> **bounded, read-only** network/API reads: cloud-metadata endpoint reachability
> and in-cluster Kubernetes `GET`/`LIST` reads plus non-persistent
> `SelfSubjectAccessReview` authorization reviews. Nothing EscapeWatch does
> mutates state. See [docs/safety-contract.md](docs/safety-contract.md).

## Features

- **Environment detection** — identifies Docker containers, Kubernetes pods,
  containerd workloads, and host systems.
- **45 read-only checks / 62 finding identifiers** across 10 categories:
  - Runtime privileges (capabilities, ambient capabilities, seccomp, AppArmor, SELinux)
  - Filesystem and mounts (runtime sockets, host paths, writable cgroups, devices)
  - Namespace isolation (hostPID, hostNetwork, hostIPC, UTS, user namespaces)
  - Kubernetes (service-account tokens, effective RBAC via authorization review, API reachability, admission webhooks)
  - Cloud metadata endpoint exposure and IMDSv1/v2 posture
  - Secrets in environment variables and mounted files (redacted)
  - Runtime socket and dangerous-port discovery (metadata only)
  - Runtime version fingerprinting — runc, containerd, CRI-O, BuildKit advisories (`EW-RT-*`)
  - Kernel advisory exposure — DirtyPipe, GameOver(lay), io_uring, unprivileged eBPF (`EW-KERN-*`)
  - Attack-chain correlation — composite multi-condition observations (`EW-CHAIN-*`)
- **Built-in advisory catalog** — the runtime- and kernel-advisory checks cite a
  single central CVE catalog (component, affected/fixed versions, severity, and
  reference URLs) rather than scattering the data across checks. List it with
  `escapewatch --advisories` (text, or `--format json`). See
  [docs/advisories.md](docs/advisories.md).
- **Evidence model** — every finding carries a read-only **state**
  (`control-present`, `control-weakness`, `potential-exposure`, `inconclusive`,
  `not-applicable`), with **severity** (consequence) and **confidence**
  (evidence quality) kept separate. See [docs/evidence-model.md](docs/evidence-model.md).
- **Risk scoring** — weighted severity × confidence with letter grades (A–F, and
  **U** for an incomplete assessment).
- **Multiple output formats** — rich terminal, compact, JSON, SARIF v2.1.0.
- **CI/CD integration** — non-interactive mode with a configurable failure threshold.
- **Plugin architecture** — register custom checks via the check registry.

## Quick start

### Build

EscapeWatch builds to a single static, dependency-free binary (CGO disabled),
cross-compilable for `linux/amd64` and `linux/arm64`:

```bash
# Build dist/escapewatch
make build

# Or run directly from source
go run ./cmd/escapewatch
```

### Run

```bash
# Full terminal report (local-only, no network)
escapewatch

# JSON output
escapewatch --format json

# SARIF for CI/CD tools
escapewatch --format sarif --output report.sarif

# CI mode — exit 1 if any HIGH or CRITICAL findings
escapewatch --ci --fail-on high

# Compact terminal report
escapewatch --format compact

# Filter to specific categories
escapewatch -c runtime-privileges -c filesystem-mounts

# List the built-in CVE/advisory catalog (text or JSON)
escapewatch --advisories
escapewatch --advisories --format json

# Add bounded, read-only network/API reads (cloud reachability + Kubernetes reads
# and non-persistent authorization reviews). Never mutates state.
escapewatch --active
```

### Run inside a container

If you are already inside the container, download a released binary straight from
GitHub and run it — it is statically linked, so no runtime or interpreter is
required:

```bash
# Choose a release version and detect the architecture
VERSION=0.4.0
case "$(uname -m)" in
  x86_64)        ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "unsupported arch: $(uname -m)" >&2; exit 1 ;;
esac

# Download, extract just the binary from the archive, and run
curl -fsSL "https://github.com/litemars/EscapeWatch/releases/download/v${VERSION}/escapewatch_${VERSION}_linux_${ARCH}.tar.gz" \
  | tar -xzf - escapewatch
./escapewatch --format json
```

To grab the newest version automatically, resolve the latest tag first:

```bash
VERSION=$(curl -fsSL https://api.github.com/repos/litemars/EscapeWatch/releases/latest \
  | grep '"tag_name":' | cut -d'"' -f4 | sed 's/^v//')
```

> **Verify before running.** EscapeWatch is a security tool — prefer the signed
> download flow (cosign signature over the checksum manifest) in
> [docs/releasing.md](docs/releasing.md) over piping an unverified binary. On a
> minimal image without `curl`, substitute `wget -qO-`.

Alternatively, copy a locally built binary in from the host:

```bash
# Built with `make build`
docker cp dist/escapewatch mycontainer:/usr/local/bin/
docker exec mycontainer escapewatch --format json
```

### Releases

Tagged releases publish reproducible, statically linked `linux/amd64` and
`linux/arm64` binaries with SHA-256 checksums, a per-archive SBOM, a keyless
[cosign](https://docs.sigstore.dev/) signature over the checksum manifest, and
SLSA build-provenance attestations. See [docs/releasing.md](docs/releasing.md)
for how releases are cut and how to verify a download.

## Evidence model

EscapeWatch reports what the observable evidence supports — it does not prove an
escape by performing one. Each finding has three independent attributes:

- **State** — the read-only verdict:
  - `control-present` — the assessed isolation control is configured/enforced.
  - `control-weakness` — directly observed configuration weakens a control.
  - `potential-exposure` — evidence suggests risk but does not establish a
    reachable condition (for example a version within an advisory range whose
    backport status is unknown).
  - `inconclusive` — evidence is unavailable, contradictory, or insufficient.
  - `not-applicable` — the check does not apply to the detected environment.
- **Severity** — the consequence *if* the weakness is relevant in context
  (`critical`/`high`/`medium`/`low`/`info`).
- **Confidence** — the quality of the evidence (`high`/`medium`/`low`).

A version match or an allowed permission is **never** promoted to a verified
escape: it stays a `potential-exposure`. A high-confidence observation of a
*secure* control is `control-present`, not a vulnerability.

See [docs/evidence-model.md](docs/evidence-model.md) for the full finding
contract and [docs/safety-contract.md](docs/safety-contract.md) for the
read-only behavior guarantees. The machine-readable output is versioned by
`schema_version`; see [schemas/report.schema.json](schemas/report.schema.json).

## What EscapeWatch does not do

By design, and enforced by the [safety contract](docs/safety-contract.md),
EscapeWatch never:

- runs exploit code, escape payloads, or exploit chains;
- executes host commands, opens reverse shells, or starts interactive sessions;
- acquires or exfiltrates credentials, tokens, or kubeconfigs;
- connects to runtime sockets to issue control requests;
- creates, mutates, deletes, or `dryRun`-creates Kubernetes resources, or
  invokes pod subresources (exec/attach/proxy/portforward/ephemeralcontainers/bind/evict);
- runs kernel syscall probes or exploit primitives, loads code, or changes sysctls.

Introducing any of these requires a new product decision, not an implementation
detail of a check.

## Output formats

### Terminal (default)

Colored output with state- and severity-coded findings, category breakdowns, and
remediation guidance.

### JSON

Structured output suitable for programmatic consumption:

```json
{
  "version": "0.3.0",
  "schema_version": "1.0.0",
  "environment": { ... },
  "summary": {
    "total_score": 124.0,
    "grade": "F",
    "finding_count": 7,
    "finding_states": { "control-weakness": 5, "potential-exposure": 1, "control-present": 1 }
  },
  "findings": [ ... ],
  "check_errors": [ ... ]
}
```

### SARIF v2.1.0

Standard static-analysis format for GitHub Code Scanning, Azure DevOps, and
other CI/CD platforms.

### CI mode

```bash
escapewatch --ci --fail-on medium --format json --output report.json
```

Exit codes:
- `0` — no findings at or above the threshold.
- `1` — findings at or above the threshold detected.
- `2` — assessment incomplete or unsupported (one or more checks could not read
  their evidence); no safe pass verdict. An incomplete assessment is graded `U`,
  so missing visibility can never become a passing result.

## Check categories

| Category | ID prefix | Description |
|---|---|---|
| Runtime Privileges | `EW-PRIV-*` | Capabilities, seccomp, AppArmor, SELinux, root user |
| Filesystem & Mounts | `EW-FS-*` | Runtime sockets, host mounts, writable cgroups, devices |
| Namespaces | `EW-NS-*` | hostPID, hostNetwork, hostIPC, UTS, user-namespace remapping |
| Kubernetes | `EW-K8S-*` | Service-account tokens, effective RBAC, API reachability, admission webhooks |
| Cloud & Metadata | `EW-CLOUD-*` | Cloud metadata reachability, IMDSv1/v2 posture |
| Secrets Exposure | `EW-SECRET-*` | Environment variables, mounted secrets, `/proc/*/environ` (redacted) |
| Runtime Sockets | `EW-SOCK-*` | UNIX sockets, abstract sockets, dangerous management ports (metadata) |
| Runtime Versions | `EW-RT-*` | runc, containerd, CRI-O, BuildKit advisory fingerprinting |
| Kernel Advisories | `EW-KERN-*` | DirtyPipe, GameOver(lay), io_uring, unprivileged eBPF |
| Attack Chains | `EW-CHAIN-*` | Multi-condition composite observations |

See [docs/checks.md](docs/checks.md) for detailed descriptions and
[docs/check-inventory.md](docs/check-inventory.md) for the generated baseline
catalog. The CVE references cited by the `EW-RT-*` and `EW-KERN-*` checks come
from a single built-in advisory catalog — list it with `escapewatch
--advisories` and see [docs/advisories.md](docs/advisories.md).

## Risk scoring

Each finding has:
- **Severity** — CRITICAL (40), HIGH (20), MEDIUM (10), LOW (3), INFO (0)
- **Confidence** — HIGH (1.0×), MEDIUM (0.7×), LOW (0.4×)
- **Weighted score** = severity weight × confidence multiplier

Overall grade:
| Score | Grade |
|---|---|
| 0 | A |
| 1–19 | B |
| 20–49 | C |
| 50–99 | D |
| 100+ | F |
| Incomplete / unsupported assessment | U |

## Project docs

- [docs/safety-contract.md](docs/safety-contract.md) — read-only behavior guarantees.
- [docs/evidence-model.md](docs/evidence-model.md) — finding states and the finding contract.
- [docs/architecture.md](docs/architecture.md) — package layout and design decisions.
- [docs/check-inventory.md](docs/check-inventory.md) — generated check catalog (`make inventory`).
- [docs/checks.md](docs/checks.md) — per-check reference.
- [docs/advisories.md](docs/advisories.md) — the built-in CVE/advisory catalog.
- [docs/releasing.md](docs/releasing.md) — how releases are built, signed, and verified.
- [schemas/report.schema.json](schemas/report.schema.json) — versioned output schema.
