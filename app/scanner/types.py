"""Shared result types for all scanner modules."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}   # lower = worse
CHECK_STATUSES = ("passed", "failed", "not_tested", "info")


@dataclass
class Finding:
    """A security observation produced from a real response."""

    key: str                      # stable id, used to avoid double-counting
    title: str
    severity: str                 # critical | high | medium | low | info
    category: str
    description: str              # technical explanation
    why_it_matters: str
    remediation: str
    example: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_RANK:
            raise ValueError(f"invalid severity {self.severity!r}")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CheckResult:
    check_id: str
    name: str
    category: str
    status: str                   # passed | failed | not_tested | info
    detail: str = ""
    finding_key: str | None = None

    def __post_init__(self) -> None:
        if self.status not in CHECK_STATUSES:
            raise ValueError(f"invalid check status {self.status!r}")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ModuleResult:
    module: str
    status: str = "completed"     # completed | not_tested | error
    reason: str = ""
    checks: list[CheckResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)

    def add(self, check: CheckResult, finding: Finding | None = None) -> None:
        if finding is not None:
            check.finding_key = finding.key
            self.findings.append(finding)
        self.checks.append(check)

    @classmethod
    def skipped(cls, module: str, reason: str, checks: list[tuple[str, str, str]] | None = None,
                status: str = "not_tested") -> "ModuleResult":
        """A module that could not run: every check is reported as not tested."""
        res = cls(module=module, status=status, reason=reason)
        for check_id, name, category in checks or []:
            res.checks.append(CheckResult(check_id, name, category, "not_tested", reason))
        return res

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "status": self.status,
            "reason": self.reason,
            "checks": [c.to_dict() for c in self.checks],
            "findings": [f.to_dict() for f in self.findings],
            "data": self.data,
        }
