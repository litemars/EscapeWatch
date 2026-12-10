from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any


class VerificationStatus(enum.Enum):
    """Result of checking whether a reported primitive is operational."""

    NOT_RUN = "not-run"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    UNKNOWN = "unknown"
    UNSUPPORTED = "unsupported"


@dataclass
class Verification:
    """Exploitability validation attached to a finding."""

    status: VerificationStatus = VerificationStatus.NOT_RUN
    method: str = ""
    detail: str = ""
    exploit_id: str = ""
    mutating: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "method": self.method,
            "detail": self.detail,
            "exploit_id": self.exploit_id or None,
            "mutating": self.mutating,
        }


class Severity(enum.Enum):
    """Finding severity level."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> int:
        return {
            Severity.CRITICAL: 40,
            Severity.HIGH: 20,
            Severity.MEDIUM: 10,
            Severity.LOW: 3,
            Severity.INFO: 0,
        }[self]

    @property
    def sarif_level(self) -> str:
        return {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }[self]


class Confidence(enum.Enum):
    """Confidence level for a finding."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def multiplier(self) -> float:
        return {
            Confidence.HIGH: 1.0,
            Confidence.MEDIUM: 0.7,
            Confidence.LOW: 0.4,
        }[self]


class Category(enum.Enum):
    """Check category."""

    PRIVILEGES = "runtime-privileges"
    FILESYSTEM = "filesystem-mounts"
    NAMESPACES = "namespaces"
    KUBERNETES = "kubernetes"
    CLOUD = "cloud-metadata"
    SOCKETS = "runtime-sockets"
    SECRETS = "secrets-exposure"
    RUNTIME = "runtime-versions"
    KERNEL = "kernel-vulns"
    CHAIN = "attack-chains"


@dataclass
class Finding:
    """A single assessment finding."""

    id: str
    title: str
    severity: Severity
    confidence: Confidence
    category: Category
    evidence: str
    why_it_matters: str
    remediation: str
    references: list[str] = field(default_factory=list)
    prerequisites: list[str] = field(default_factory=list)
    blocked_by: list[str] = field(default_factory=list)
    verification: Verification = field(default_factory=Verification)
    score_excluded_reason: str = ""

    @property
    def weighted_score(self) -> float:
        if self.score_excluded_reason:
            return 0.0
        return self.severity.weight * self.confidence.multiplier

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "category": self.category.value,
            "evidence": self.evidence,
            "why_it_matters": self.why_it_matters,
            "remediation": self.remediation,
            "references": self.references,
            "prerequisites": self.prerequisites,
            "blocked_by": self.blocked_by,
            "verification": self.verification.to_dict(),
            "score_excluded_reason": self.score_excluded_reason or None,
            "weighted_score": self.weighted_score,
        }


@dataclass
class CheckError:
    """A check that could not produce a trustworthy answer."""

    check: str
    category: str
    error: str

    def to_dict(self) -> dict[str, str]:
        return {
            "check": self.check,
            "category": self.category,
            "error": self.error,
        }


@dataclass
class EnvironmentInfo:
    """Detected runtime environment details."""

    is_container: bool = False
    is_docker: bool = False
    is_kubernetes: bool = False
    is_containerd: bool = False
    is_host: bool = False
    is_rootless: bool = False
    allow_active_probes: bool = False
    kernel_version: str = ""
    cgroup_version: str = ""
    init_process: str = ""
    hostname: str = ""
    container_id: str = ""
    runtime_hints: list[str] = field(default_factory=list)
    namespace_ids: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_container": self.is_container,
            "is_docker": self.is_docker,
            "is_kubernetes": self.is_kubernetes,
            "is_containerd": self.is_containerd,
            "is_host": self.is_host,
            "is_rootless": self.is_rootless,
            "allow_active_probes": self.allow_active_probes,
            "kernel_version": self.kernel_version,
            "cgroup_version": self.cgroup_version,
            "init_process": self.init_process,
            "hostname": self.hostname,
            "container_id": self.container_id,
            "runtime_hints": self.runtime_hints,
            "namespace_ids": self.namespace_ids,
        }

    @property
    def summary(self) -> str:
        parts = []
        if self.is_kubernetes:
            parts.append("Kubernetes pod")
        elif self.is_docker:
            parts.append("Docker container")
        elif self.is_containerd:
            parts.append("containerd container")
        elif self.is_container:
            parts.append("container (unknown runtime)")
        else:
            parts.append("host")
        if self.is_rootless:
            parts.append("rootless")
        return ", ".join(parts)


@dataclass
class CategoryScore:
    """Aggregated score for a check category."""

    category: Category
    total_score: float = 0.0
    finding_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0


@dataclass
class AssessmentResult:
    """Complete assessment result."""

    environment: EnvironmentInfo
    findings: list[Finding] = field(default_factory=list)
    check_count: int = 0
    check_errors: list[CheckError] = field(default_factory=list)
    suppressed_candidate_count: int = 0

    @property
    def total_score(self) -> float:
        return sum(f.weighted_score for f in self.findings)

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
        for sev in order:
            if any(f.severity == sev for f in self.findings):
                return sev
        return None

    def category_scores(self) -> dict[Category, CategoryScore]:
        scores: dict[Category, CategoryScore] = {}
        for f in self.findings:
            if f.category not in scores:
                scores[f.category] = CategoryScore(category=f.category)
            cs = scores[f.category]
            cs.total_score += f.weighted_score
            cs.finding_count += 1
            counter = f"{f.severity.name.lower()}_count"
            setattr(cs, counter, getattr(cs, counter) + 1)
        return scores

    @property
    def grade(self) -> str:
        # A partial assessment cannot justify a hardening grade, even if the
        # checks that did finish happened to return findings.
        if self.check_errors:
            return "U"
        s = self.total_score
        if s == 0:
            return "A"
        if s < 20:
            return "B"
        if s < 50:
            return "C"
        if s < 100:
            return "D"
        return "F"

    def to_dict(self) -> dict[str, Any]:
        from escapewatch import __version__

        return {
            "version": __version__,
            "environment": self.environment.to_dict(),
            "summary": {
                "total_score": self.total_score,
                "grade": self.grade,
                "finding_count": len(self.findings),
                "max_severity": self.max_severity.value if self.max_severity else None,
                "checks_executed": self.check_count,
                "checks_failed": len(self.check_errors),
                "assessment_complete": not self.check_errors,
                "suppressed_candidate_count": self.suppressed_candidate_count,
                "categories": {
                    cat.value: {
                        "total_score": cs.total_score,
                        "finding_count": cs.finding_count,
                    }
                    for cat, cs in self.category_scores().items()
                },
            },
            "findings": [f.to_dict() for f in self.findings],
            "check_errors": [e.to_dict() for e in self.check_errors],
        }
