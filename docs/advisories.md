# Advisory catalog

EscapeWatch keeps the CVE/advisory metadata that its version- and kernel-driven
checks rely on in a single built-in catalog (`internal/advisories`), rather than
scattering reference URLs, affected-version strings, and severities across
individual checks. Centralizing it means:

- the `EW-RT-*` (runc, containerd, CRI-O, BuildKit) and `EW-KERN-*` (kernel)
  checks cite the catalog by CVE id, so their reference lists never drift;
- the advisory data can be listed and consumed on its own, independent of a scan;
- adding or correcting an advisory is a one-place edit.

The catalog is static reference material. Listing it performs **no I/O and no
network calls**, and it is available without `--active`.

## Listing the catalog

```bash
# Human-readable listing
escapewatch --advisories

# Machine-readable (ordered by CVE id)
escapewatch --advisories --format json

# Write to a file
escapewatch --advisories --format json --output advisories.json
```

## Record shape

Each advisory carries:

| Field | Meaning |
|---|---|
| `id` | Canonical CVE id. |
| `aliases` | Other CVE ids fixed by the same disclosure (e.g. a trinity). |
| `component` | `runc`, `containerd`, `cri-o`, `buildkit`, or `linux-kernel`. |
| `title` | Short human name for the advisory. |
| `affected` | Affected / fixed version summary. |
| `severity` | EscapeWatch's own rating, kept in step with the severity the matching check assigns — **not** an official CVSS score. |
| `references` | Canonical reference URLs. |

`Get(id)` resolves either a canonical id or any alias, so a check or consumer can
look up `CVE-2023-2640` and receive the `CVE-2023-0386` (GameOver(lay)) record.

## Current catalog

| CVE | Component | Severity | Aliases | Affected |
|---|---|---|---|---|
| CVE-2019-5736 | runc | critical | — | runc before 1.0.0-rc7 (Docker before 18.09.2) |
| CVE-2020-15257 | containerd | high | — | containerd 1.3.0–1.3.8 and 1.4.0–1.4.2; fixed in 1.3.9 / 1.4.3 |
| CVE-2021-30465 | runc | high | — | runc before 1.0.1 |
| CVE-2022-0492 | linux-kernel | high | — | Linux cgroup v1 release_agent; exploitable with CAP_SYS_ADMIN or an unguarded cgroup mount |
| CVE-2022-0811 | cri-o | critical | — | CRI-O 1.19–1.23 before 1.19.6 / 1.20.7 / 1.21.6 / 1.22.3 / 1.23.2 |
| CVE-2022-0847 | linux-kernel | medium | — | Linux 5.8 before 5.10.102 / 5.15.25 / 5.16.11 (fixed in 5.17) |
| CVE-2023-0386 | linux-kernel | medium | CVE-2023-2640, CVE-2023-32629 | Linux OverlayFS before 6.2; distribution backport status varies |
| CVE-2023-6817 | linux-kernel | high | — | Linux io_uring; fixed in 6.6.3 |
| CVE-2024-0582 | linux-kernel | high | — | Linux io_uring; fixed in 6.6.14 |
| CVE-2024-21626 | runc | critical | — | runc before 1.1.12 |
| CVE-2024-23651 | buildkit | high | CVE-2024-23652, CVE-2024-23653 | BuildKit before 0.12.5 |
| CVE-2025-31133 | runc | critical | CVE-2025-52565, CVE-2025-52881 | runc 1.2.0–1.2.7, 1.3.0–1.3.2, 1.4.0-rc.0–rc.2; fixed in 1.2.8 / 1.3.3 / 1.4.0-rc.3 |

This table is generated from the live catalog (`escapewatch --advisories`); the
authoritative source is `internal/advisories/advisories.go`.

## Severity caveat

The `severity` field is EscapeWatch's advisory rating, aligned to the severity
the corresponding check assigns to its finding. It is intentionally **not** a
verbatim CVSS score, and it is independent of a finding's **state** — a version
match is reported as `potential-exposure`, never a proven escape. See
[evidence-model.md](evidence-model.md).
