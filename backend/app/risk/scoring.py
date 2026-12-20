"""Deterministic, versioned SecureFlow prioritization heuristic (not CVSS or a gate)."""

from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal
from math import isfinite
from typing import Any

MODEL_VERSION = "secureflow-risk-v1"
SEVERITY_BASE = {"critical": 95, "high": 80, "medium": 55, "low": 25, "info": 0}
CRITICALITY = {"low": 25, "medium": 50, "high": 75, "critical": 100}
EXPOSURE = {"internal": 25, "other": 75, "internet-facing": 100}
ENVIRONMENT = {"development": 25, "testing": 50, "staging": 75, "production": 100}
WEIGHTS = {"technical": 70, "criticality": 15, "exposure": 10, "environment": 5}
SOURCE_KINDS = ("semgrep:sast", "trivy:dependency", "trivy:configuration", "gitleaks:secrets")
ALL_KINDS = (*SOURCE_KINDS, "trivy:container")
LEVELS = ("critical", "high", "medium", "low", "info")
UNKNOWN_BASE = 60


@dataclass(frozen=True)
class Context:
    criticality: str
    exposure: str
    environment: str


@dataclass(frozen=True)
class Result:
    score: int
    level: str
    rationale: dict[str, Any]
    estimated: bool


def level(score: int) -> str:
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 15:
        return "low"
    return "info"


def score_finding(severity: str, cvss: float | None, context: Context) -> Result:
    if severity not in SEVERITY_BASE and severity != "unknown":
        raise ValueError("Unknown severity")
    if cvss is not None and (not isfinite(cvss) or not 0 <= cvss <= 10):
        raise ValueError("Invalid CVSS score")
    if (
        context.criticality not in CRITICALITY
        or context.exposure not in EXPOSURE
        or context.environment not in ENVIRONMENT
    ):
        raise ValueError("Invalid risk context")
    observed = Decimal(str(cvss)) * 10 if cvss is not None else None
    anchor = SEVERITY_BASE.get(severity)
    if observed is None and anchor is None:
        base = Decimal(UNKNOWN_BASE)
        basis = "unknown_fallback"
    elif observed is None:
        base = Decimal(anchor if anchor is not None else UNKNOWN_BASE)
        basis = "severity_fallback"
    elif anchor is not None and Decimal(anchor) > observed:
        base = Decimal(anchor)
        basis = "severity_floor"
    else:
        base = observed
        basis = "reported_cvss"
    values = {
        "technical": base,
        "criticality": Decimal(CRITICALITY[context.criticality]),
        "exposure": Decimal(EXPOSURE[context.exposure]),
        "environment": Decimal(ENVIRONMENT[context.environment]),
    }
    points = {key: value * WEIGHTS[key] / 100 for key, value in values.items()}
    total = int(sum(points.values(), Decimal(0)).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    rationale = {
        "original_severity": severity,
        "reported_cvss": cvss,
        "technical_basis": basis,
        "severity_anchor": anchor,
        "weights": dict(WEIGHTS),
        "factor_values": {key: float(value) for key, value in values.items()},
        "contributions": {key: float(value) for key, value in points.items()},
        "unrounded_score": float(sum(points.values(), Decimal(0))),
    }
    return Result(total, level(total), rationale, cvss is None or severity == "unknown")


def coverage(executions: list[dict[str, Any]], scan_status: str) -> tuple[str, dict[str, str]]:
    states = {kind: "not_requested" for kind in ALL_KINDS}
    for execution in executions:
        kind = execution["kind"]
        if kind in states:
            states[kind] = execution["status"]
    if scan_status != "complete" or any(
        s not in {"complete", "not_requested"} for s in states.values()
    ):
        state = "partial"
    elif any(states[kind] != "complete" for kind in SOURCE_KINDS):
        state = "limited"
    else:
        state = "collected"
    return state, states
