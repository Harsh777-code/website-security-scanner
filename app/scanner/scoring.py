"""Security scoring engine (an educational heuristic, not a certification)."""
from __future__ import annotations

from typing import Any, Iterable

from app.scanner.types import SEVERITY_ORDER, SEVERITY_RANK, CheckResult, Finding

DEDUCTIONS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
RATINGS = [(90, "Excellent"), (75, "Good"), (50, "Needs Improvement"), (0, "Poor")]

DISCLAIMER = ("This score is an educational heuristic computed from a small set of passive, non-invasive checks. "
              "It is not a formal security assessment, penetration test or certification, and a high score does not mean a site is secure.")

METHODOLOGY = [
    "The score starts at 100.",
    "Each unique finding deducts points by severity: Critical 25, High 15, Medium 8, Low 3, Informational 0. The minimum score is 0.",
    "Findings are de-duplicated by key, so one underlying issue is only deducted once even if several checks observed it.",
    "Checks that could not be performed (timeouts, blocked targets, not applicable) are reported as 'Not tested' and never reduce the score.",
    "Informational observations (for example a Server header without a version number) are listed but cost 0 points.",
    "Rating: 90-100 Excellent, 75-89 Good, 50-74 Needs Improvement, 0-49 Poor. The risk level is the highest severity among scored findings.",
    "Because untested checks are not penalised, always read the 'Not tested' count next to the score.",
]


def rating_for(score: int) -> str:
    for threshold, label in RATINGS:
        if score >= threshold:
            return label
    return "Poor"


def calculate_score(findings: Iterable[Finding], checks: Iterable[CheckResult]) -> dict[str, Any]:
    """Compute the score from actual findings only."""
    checks = list(checks)
    not_tested_keys = {c.finding_key for c in checks if c.status == "not_tested" and c.finding_key}

    unique: dict[str, Finding] = {}
    for f in findings:
        if f.key in not_tested_keys:        # never score something that was not actually tested
            continue
        cur = unique.get(f.key)
        if cur is None or SEVERITY_RANK[f.severity] < SEVERITY_RANK[cur.severity]:
            unique[f.key] = f

    deductions = []
    score = 100
    for f in sorted(unique.values(), key=lambda x: (SEVERITY_RANK[x.severity], x.key)):
        points = DEDUCTIONS[f.severity]
        score -= points
        deductions.append({"key": f.key, "title": f.title, "severity": f.severity, "points": points})
    score = max(0, score)

    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in unique.values():
        counts[f.severity] += 1
    worst = next((s for s in SEVERITY_ORDER[:4] if counts[s]), None)
    risk = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}.get(worst, "Minimal")

    status_counts = {"passed": 0, "failed": 0, "not_tested": 0, "info": 0}
    for c in checks:
        status_counts[c.status] += 1

    return {
        "score": score,
        "rating": rating_for(score),
        "risk_level": risk,
        "total_findings": len(unique),
        "severity_counts": counts,
        "passed_checks": status_counts["passed"],
        "failed_checks": status_counts["failed"],
        "not_tested_checks": status_counts["not_tested"],
        "informational_checks": status_counts["info"],
        "total_checks": len(checks),
        "deductions": deductions,
        "methodology": METHODOLOGY,
        "disclaimer": DISCLAIMER,
    }
