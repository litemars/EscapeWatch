# EscapeWatch evidence model and finding contract

EscapeWatch reports **read-only observations** about the workload-to-host and
workload-to-node isolation boundary. Each finding carries an explicit *state*
describing what the evidence supports, a *severity* describing consequence, and
a *confidence* describing evidence quality. These three are deliberately
independent.

See also the [read-only safety contract](safety-contract.md).

## Finding states

| State | Meaning | Example |
|---|---|---|
| `control-present` | Evidence shows the assessed isolation control is configured or enforced for the current context. | Seccomp reported as enforced; IMDSv2 enforced. |
| `control-weakness` | Directly observed configuration weakens an expected isolation control. | The current process shares a host namespace or sees a runtime socket mount. |
| `potential-exposure` | Evidence suggests risk but does not establish a reachable or exploitable condition. | A runtime/kernel version falls within an advisory range, but backport status is unknown. |
| `inconclusive` | Evidence is unavailable, contradictory, unsupported, or insufficient for a reliable conclusion. | An applicable admission policy cannot be read with the current identity. |
| `not-applicable` | The check does not apply to the detected environment. | A Kubernetes-specific check in a standalone container. |

`inconclusive` is also expressed at the run level through `check_errors`: a
check that cannot read its required evidence is surfaced, never swallowed. A run
with check errors is graded `U` (undetermined), because a partial assessment
cannot justify a hardening grade.

## Severity is separate from confidence and state

- **Severity** = the consequence *if* the observed weakness is relevant in
  context (`critical`, `high`, `medium`, `low`, `info`).
- **Confidence** = the quality of the evidence (`high`, `medium`, `low`).
- **State** = the read-only verdict (table above).

This separation is a hard rule: a potentially critical condition backed only by
weak version evidence must remain a **low-confidence `potential-exposure`**, and
a high-confidence observation of a *secure* control is `control-present`, not a
vulnerability. Version strings, permissions, and environmental hints are never
promoted to a verified escape.

## How a finding's state is determined

A check may set `state` explicitly. When it does not, EscapeWatch derives a
conservative default (`Finding.effective_state`):

1. `info` severity → `control-present` (an observed hardening control).
2. Version-/advisory-driven categories (`runtime-versions`, `kernel-vulns`) →
   `potential-exposure` — a version match cannot account for vendor backports,
   kernel configuration, or the external operation needed to trigger it.
3. `low` confidence → `potential-exposure`.
4. Otherwise → `control-weakness` (a directly observed weakening of a control).

Checks are expected to set `state` explicitly over time, especially to emit
`inconclusive` and `not-applicable` where appropriate.

## Minimum fields for every finding

- Stable `id`, `title`, `category`, `severity`, `confidence`, and `state`.
- `evidence`: what was observed (metadata, redacted).
- `why_it_matters`: the isolation consequence.
- `remediation`: a defensive configuration change — never abuse instructions.
- `references`, and where relevant `prerequisites` / `blocked_by`.
- `score_excluded_reason` when a composite finding already accounts for the
  finding's score (correlation deduplication).

The finding and report shapes are versioned by `SCHEMA_VERSION` (currently
`1.0.0`), emitted as `schema_version` in JSON output and `schemaVersion` in the
SARIF invocation summary. See [schemas/report.schema.json](../schemas/report.schema.json).

## Scoring

Scoring is an operator aid, not a claim of exploitability.

- Weighted score = severity weight × confidence multiplier.
- Severity weights: critical 40, high 20, medium 10, low 3, info 0.
- Confidence multipliers: high 1.0, medium 0.7, low 0.4.
- Grades: A (0), B (1–19), C (20–49), D (50–99), F (100+), and **U** for any
  incomplete assessment.
- Composite attack-chain findings supersede their component scores so one path
  is not counted twice; the component evidence is still reported.
