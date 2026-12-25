"""Core data models for Cloud Cost & Security Guardian.

The scanner works on a plain inventory: a list of resources described as
dictionaries (loaded from JSON, produced by the mock provider, or mapped
from a real cloud API by a provider adapter). Keeping the core free of any
cloud SDK means every rule can be unit-tested with synthetic data at zero
cost, and a new provider only has to emit this shape.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}[self.value]


class Category(str, Enum):
    SECURITY = "security"
    COST = "cost"
    GOVERNANCE = "governance"


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: Category
    resource_id: str
    resource_type: str
    detail: str
    recommendation: str
    # Estimated monthly saving in the inventory's currency units, based on
    # the resource's own monthly_cost field. 0 when not a cost finding.
    estimated_monthly_saving: float = 0.0

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category.value,
            "resource_id": self.resource_id,
            "resource_type": self.resource_type,
            "detail": self.detail,
            "recommendation": self.recommendation,
            "estimated_monthly_saving": round(self.estimated_monthly_saving, 2),
        }


@dataclass
class ScanResult:
    account: str
    scanned_at: str
    resources_scanned: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    @property
    def estimated_monthly_saving(self) -> float:
        return round(sum(f.estimated_monthly_saving for f in self.findings), 2)

    @property
    def security_score(self) -> int:
        """0-100 score: start at 100, deduct per security/governance finding.

        Cost findings do not lower the security score; they are reported as
        estimated savings instead. Deductions are capped per severity so one
        noisy rule cannot zero the score on its own.
        """
        deductions = {Severity.CRITICAL: 15, Severity.HIGH: 8,
                      Severity.MEDIUM: 3, Severity.LOW: 1, Severity.INFO: 0}
        caps = {Severity.CRITICAL: 60, Severity.HIGH: 40,
                Severity.MEDIUM: 20, Severity.LOW: 10, Severity.INFO: 0}
        spent: dict[Severity, int] = {s: 0 for s in Severity}
        for f in self.findings:
            if f.category is Category.COST:
                continue
            spent[f.severity] = min(caps[f.severity],
                                    spent[f.severity] + deductions[f.severity])
        return max(0, 100 - sum(spent.values()))

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings,
                      key=lambda f: (-f.severity.rank, -f.estimated_monthly_saving,
                                     f.rule_id, f.resource_id))

    def to_dict(self) -> dict:
        return {
            "account": self.account,
            "scanned_at": self.scanned_at,
            "resources_scanned": self.resources_scanned,
            "security_score": self.security_score,
            "counts_by_severity": self.counts_by_severity,
            "estimated_monthly_saving": self.estimated_monthly_saving,
            "estimated_annual_saving": round(self.estimated_monthly_saving * 12, 2),
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }
