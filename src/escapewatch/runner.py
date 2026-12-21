from __future__ import annotations

import logging
import os
import sys

from escapewatch.checks.base import CheckRegistry
from escapewatch.environment import detect_environment
from escapewatch.models import (
    AssessmentResult,
    Category,
    CheckError,
    EnvironmentInfo,
)

logger = logging.getLogger("escapewatch")

# Import check modules to trigger registration
import escapewatch.checks.privileges  # noqa: F401
import escapewatch.checks.filesystem  # noqa: F401
import escapewatch.checks.namespaces  # noqa: F401
import escapewatch.checks.kubernetes  # noqa: F401
import escapewatch.checks.cloud  # noqa: F401
import escapewatch.checks.sockets  # noqa: F401
import escapewatch.checks.runtime_versions  # noqa: F401
import escapewatch.checks.kernel  # noqa: F401
import escapewatch.checks.chains  # noqa: F401


def _suppress_correlated_scores(findings: list) -> None:
    """Keep component evidence but do not charge twice for one attack path."""
    ids = {f.id for f in findings}
    superseded: dict[str, set[str]] = {}
    if "EW-CHAIN-001" in ids:
        superseded["EW-CHAIN-001"] = {"EW-NS-001", "EW-PRIV-002", "EW-FS-011"}
    if "EW-CHAIN-002" in ids:
        superseded["EW-CHAIN-002"] = {"EW-FS-004", "EW-FS-008", "EW-PRIV-002"}
    if "EW-CHAIN-003" in ids:
        superseded["EW-CHAIN-003"] = {"EW-NS-002", "EW-PRIV-008", "EW-SOCK-004", "EW-RT-003"}
    if "EW-KERN-003" in ids:
        superseded.setdefault("EW-KERN-003", set()).add("EW-FS-012")

    for chain_id, components in superseded.items():
        for finding in findings:
            if finding.id in components and not finding.score_excluded_reason:
                finding.score_excluded_reason = f"superseded by {chain_id}"

    fs_socket_paths = {
        _path for finding in findings if finding.id == "EW-FS-001"
        for _path in [finding.evidence.rsplit(": ", 1)[-1]]
    }
    if fs_socket_paths:
        for finding in findings:
            if finding.id.startswith("EW-SOCK-001") and any(
                path in finding.evidence for path in fs_socket_paths
            ):
                finding.score_excluded_reason = "same socket already scored by EW-FS-001"


def run_assessment(
    categories: list[Category] | None = None,
    environment: EnvironmentInfo | None = None,
    active: bool = False,
) -> AssessmentResult:
    """Run the full read-only assessment pipeline.

    Args:
        categories: Optional list of categories to restrict checks to.
                    If None, all categories are checked.
        environment: Optional pre-detected environment (for testing).
        active: Allow bounded, read-only network/API reads (cloud metadata
                reachability and in-cluster Kubernetes reads plus non-persistent
                SelfSubjectAccessReview authorization reviews). No mutations are
                ever performed. See docs/safety-contract.md.
    """
    if environment is None:
        environment = detect_environment()
    environment.allow_active_probes = active

    result = AssessmentResult(environment=environment)

    if not sys.platform.startswith("linux"):
        result.check_errors.append(CheckError(
            check="environment",
            category="environment",
            error=f"Unsupported platform: {sys.platform}; EscapeWatch requires Linux /proc and /sys",
        ))
        return result
    for required in ("/proc/self/status", "/proc/self/mountinfo", "/proc/self/uid_map"):
        if not os.path.exists(required):
            result.check_errors.append(CheckError(
                check="visibility",
                category="environment",
                error=f"Required kernel evidence is unavailable: {required}",
            ))

    checks = CheckRegistry.all_checks()
    if environment.is_host:
        # On a node, shared namespaces, host mounts, root, and management
        # listeners are normal host properties rather than container escapes.
        checks = [c for c in checks if c.category in {Category.RUNTIME, Category.KERNEL}]
    if categories:
        checks = [c for c in checks if c.category in categories]
    result.check_count = len(checks)

    for check_class in checks:
        try:
            check = check_class(environment)
            findings = check.run()
            result.findings.extend(findings)
        except Exception as exc:
            # Log the error so check bugs are visible instead of silently
            # swallowed, but don't let one check crash the whole assessment.
            logger.warning(
                "Check %s failed: %s",
                getattr(check_class, "name", check_class.__name__),
                sys.exc_info()[1],
                exc_info=True,
            )
            result.check_errors.append(CheckError(
                check=getattr(check_class, "name", check_class.__name__),
                category=getattr(getattr(check_class, "category", None), "value", "unknown"),
                error=f"{type(exc).__name__}: {exc}",
            ))

    # Correlation runs on the final finding set so a composite attack-chain
    # finding is scored once instead of double-counting its components.
    _suppress_correlated_scores(result.findings)

    return result
