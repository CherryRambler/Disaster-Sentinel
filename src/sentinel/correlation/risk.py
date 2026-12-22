"""Severity and risk assessment (brief section 3).

The correlation engine decides whether something needs action. This module turns that
decision into a disaster family (natural, man-made or infrastructure), a risk score from
0 to 100, and one of four severity levels. Every point in the score has a stated reason,
so an operator can see why one incident ranks above another.

    LOW       minor issue, recorded only
    MEDIUM    partial failure of a resource
    HIGH      major disruption
    CRITICAL  severe failure, or an attack that needs a person for every risky step
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..config import Policy

SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
RANK = {name: i for i, name in enumerate(SEVERITIES)}
FAMILY_NAMES = {"natural": "Natural", "man_made": "Man-made", "infrastructure": "Infrastructure"}
# How much a natural hazard alert on its own puts a node at risk.
HAZARD_RISK = {"unknown": 10, "minor": 15, "moderate": 35, "severe": 55, "extreme": 75}


@dataclass
class Assessment:
    family: str
    risk: int
    severity: str
    factors: list[str] = field(default_factory=list)


def band(score: int, pol: Policy) -> str:
    b = pol.severity_bands
    if score >= b.critical:
        return "CRITICAL"
    if score >= b.high:
        return "HIGH"
    if score >= b.medium:
        return "MEDIUM"
    return "LOW"


def assess(category: str, acts: bool, attrs: dict, pol: Policy, hazard_severity: str | None = None,
           official_hazard_nearby: bool = False) -> Assessment:
    """Score one correlation decision. ``acts`` is False for observe-only decisions."""
    cat = pol.category(category)
    if not acts:
        score = min(cat.base_risk, pol.severity_bands.medium - 1)
        return Assessment(cat.family, score, "LOW", [f"{cat.label}: a single signal, recorded only"])

    if category in {"hazard_watch", "hazard_infrastructure"} and hazard_severity:
        score = max(cat.base_risk, HAZARD_RISK.get(hazard_severity, 10))
        factors = [f"{cat.label}: official alert rated {hazard_severity}, risk {score}"]
    else:
        score = cat.base_risk
        factors = [f"{cat.label}: base risk {cat.base_risk}"]

    affected = int(attrs.get("affected", 1) or 1)
    if affected > 1:
        extra = min(15, 3 * (affected - 1))
        score += extra
        factors.append(f"{affected} resources affected: +{extra}")
    if attrs.get("critical"):
        score += 10
        factors.append("A resource marked critical is affected: +10")
    if official_hazard_nearby and category not in {"hazard_watch", "hazard_infrastructure"}:
        score += 15
        factors.append("An official hazard alert covers this node: +15")
    if attrs.get("ml_confirmed"):
        score += 5
        factors.append("The machine-learning anomaly model agrees: +5")

    score = max(0, min(100, score))
    severity = band(score, pol)
    if RANK[severity] < RANK["MEDIUM"]:
        # Anything the engine acts on is at least a partial failure.
        severity = "MEDIUM"
        score = max(score, pol.severity_bands.medium)
    return Assessment(cat.family, score, severity, factors)


def raise_risk(score: int, by: int, pol: Policy) -> tuple[int, str]:
    """A failed recovery makes an incident more dangerous, never less."""
    new = max(0, min(100, (score or 0) + by))
    return new, band(new, pol)
