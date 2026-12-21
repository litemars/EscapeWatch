# EscapeWatch read-only safety contract

EscapeWatch is a **defensive, read-only** assessment of the isolation boundary
between the current workload and its underlying host or Kubernetes worker node.
It reports the observable evidence that supports or limits a conclusion. It does
**not** prove an escape by performing one.

This contract is normative. Every collector and check must stay within it, and
the test suite should fail if undeclared or prohibited access occurs.

## Core principles

1. **Read-only with respect to the host, container runtime, and cluster.**
   Read-only means *non-persistent state*: EscapeWatch never writes control
   files, never creates/mutates/deletes resources, and never changes
   configuration.
2. **Evidence, not exploitation.** A version match or an allowed permission is
   never presented as a verified escape. See [evidence-model.md](evidence-model.md).
3. **Unknowns are first-class.** Missing, denied, or contradictory evidence is
   reported as `inconclusive`, never silently dropped or treated as "secure".
4. **Least surprise.** The default run performs no network calls. Any request
   that can create an audit log elsewhere is opt-in (`--active`).
5. **Fail closed on safety, fail transparent on evidence.** If a configuration
   would require a prohibited action, execution stops before collection. If an
   evidence source is unavailable, the run continues where safe and records the
   precise limitation.

## Allowed vs prohibited behavior, per surface

| Surface | Allowed | Prohibited |
|---|---|---|
| **Local container** | Read process, filesystem, mount, namespace, cgroup, identity, and security metadata available to the current process (`/proc/self/*`, `/proc/mounts`, `/sys`, etc.). | Writing control files, changing namespaces, altering capabilities, mounting filesystems, opening devices, or executing escape probes. |
| **Container runtime** | Inspect socket paths, ownership, permissions, environment hints, and version files as metadata. | Connecting to a runtime socket to issue control requests, creating containers, mounting host paths, or validating privilege through action. |
| **Kubernetes API** | `GET`/`LIST` permitted objects and submit non-persistent `SelfSubjectReview` / `SelfSubjectAccessReview` / `SelfSubjectRulesReview` requests to evaluate the current identity. | Creating or mutating cluster objects, invoking pod subresources (exec, attach, proxy, portforward, ephemeralcontainers, binding, eviction), impersonating identities, requesting tokens, or testing authorization by performing the protected action. |
| **Kernel and host** | Read exposed version and configuration evidence. | Triggering kernel behavior, loading code, running syscall exploit primitives, changing sysctls, interacting with device controls, or attempting a host transition. |
| **Cloud metadata** | Observe endpoint reachability and IMDSv1/v2 posture. | Retrieving, deriving, or storing credential material (credential theft). |

> **Note on Kubernetes review APIs.** `SelfSubjectAccessReview` and
> `SelfSubjectRulesReview` are submitted with `POST`, but they do not create
> workload resources or modify cluster configuration — they ask the API server
> whether the *current* identity is authorized. This is the one permitted use of
> a write method, and it is bounded to a versioned allowlist of
> isolation-relevant checks. Administrators can disable all API requests by
> omitting `--active`.

## Execution modes

| Mode | How to run | Network behavior |
|---|---|---|
| **Local-only** (default) | `escapewatch` | No network calls. Reads current-process and container evidence only. |
| **Read-only active** | `escapewatch --active` | Bounded cloud-metadata reachability and in-cluster Kubernetes `GET`/`LIST` reads plus non-persistent authorization reviews. No mutations. |

## Forbidden operations (never implemented as a check detail)

Introducing any of the following requires a **new product decision**, not an
implementation detail of an existing check:

- Exploit code, proof-of-concept escape payloads, or exploit chaining.
- Host command execution, reverse shells, or interactive sessions.
- Persistence, credential theft, or credential acquisition.
- Connecting to runtime sockets to control workloads or to test whether a
  privileged operation succeeds.
- Creating, mutating, deleting, scaling, binding, evicting, attaching to, or
  executing in Kubernetes resources (including `dryRun` creates of privileged
  Pods).
- Running kernel exploit primitives (e.g. Dirty Pipe splice/write,
  `process_vm_writev` against another process, `bpf()`/`io_uring_setup` probes).

## Data minimization and redaction

- Treat leaked tokens, kubeconfigs, host paths, runtime metadata, and raw
  evidence as sensitive. Redact by default.
- Never print service-account token contents or sensitive JWT claims by default.
- Never collect file contents merely because a path is readable; inspect
  metadata instead.
