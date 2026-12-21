"""Fail-closed release decision heuristic. Evidence labels are not attestations."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from app.models import Finding, GateException, Project, ScanRun
from app.risk.scoring import SOURCE_KINDS, Context, coverage, score_finding
from app.schemas.gate import PolicyRules, Release

GATE_VERSION = "secureflow-gate-v2"


def utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def default_policy(environment: str) -> PolicyRules:
    thresholds = {
        "development": (65, 85, 72),
        "testing": (60, 80, 48),
        "staging": (50, 75, 24),
        "production": (40, 65, 24),
    }
    warn, block, age = thresholds[environment]
    return PolicyRules(
        warn_at=warn,
        block_at=block,
        max_age_hours=age,
        require_container=environment in {"staging", "production"},
    )


def protected_finding(finding: Finding) -> bool:
    return finding.category == "gitleaks:secrets" or finding.severity in {"critical", "unknown"}


@dataclass
class Outcome:
    decision: str
    score: int | None
    reasons: list[dict[str, Any]]
    coverage: dict[str, str]
    expires_at: datetime


def evaluate(
    project: Project,
    scan: ScanRun,
    release: Release,
    rules: PolicyRules,
    findings: list[Finding],
    exceptions: list[GateException],
    version: int,
    now: datetime,
    sbom_present: bool = False,
) -> Outcome:
    reasons: dict[str, dict[str, Any]] = {}

    def add(
        code: str, action: str, fingerprint: str | None = None, exception_id: UUID | None = None
    ) -> None:
        result = reasons.setdefault(
            code,
            {
                "code": code,
                "action": action,
                "count": 0,
                "sample_fingerprints": [],
                "applied_exception_ids": [],
            },
        )
        result["count"] += 1
        if fingerprint and len(result["sample_fingerprints"]) < 20:
            result["sample_fingerprints"].append(fingerprint)
        if exception_id and len(result["applied_exception_ids"]) < 100:
            result["applied_exception_ids"].append(str(exception_id))

    state, states = coverage(scan.executions, scan.status)
    states["sbom"] = "complete" if sbom_present else "not_requested"
    if rules.require_sbom and not sbom_present:
        add("missing_sbom", "BLOCK")
    required = set(SOURCE_KINDS)
    # Production and staging require a container independently of any custom policy.
    if (
        rules.require_container
        or release.environment in {"staging", "production"}
        or scan.image_reference
        or scan.archive_sha256
        or release.image_reference
        or release.archive_sha256
    ):
        required.add("trivy:container")
    if any(states[k] != "complete" for k in required) or state == "partial":
        add("incomplete_scan", "BLOCK")
    if project.status != "active" or release.environment not in project.environments:
        add("inactive_or_unregistered_context", "BLOCK")
    if scan.commit_sha != release.commit_sha or scan.branch != release.branch:
        add("source_identity_mismatch", "BLOCK")
    if release.environment == "production" and release.branch != project.default_branch:
        add("production_branch_mismatch", "BLOCK")
    if (
        scan.image_reference != release.image_reference
        or scan.archive_sha256 != release.archive_sha256
    ):
        add("image_identity_mismatch", "BLOCK")
    if "trivy:container" in required and not (release.image_reference or release.archive_sha256):
        add("missing_image_identity", "BLOCK")
    finished = utc(scan.finished_at)
    created = utc(scan.created_at)
    # Both client timestamp and server receipt must be fresh. Client dates are untrusted labels.
    deadline = min(finished, created) + timedelta(hours=rules.max_age_hours)
    if (
        now >= deadline
        or finished > now + timedelta(minutes=5)
        or utc(scan.started_at) > now + timedelta(minutes=5)
        or created > now
    ):
        add("stale_or_future_evidence", "BLOCK")
    if len(findings) != scan.finding_count:
        add("finding_count_mismatch", "BLOCK")
    valid: dict[UUID, GateException] = {}
    for item in exceptions:
        if (
            item.scan_id == scan.id
            and item.environment == release.environment
            and item.policy_version == version
            and item.revoked_at is None
            and utc(item.expires_at) > now
        ):
            current = valid.get(item.finding_id)
            if current is None or utc(item.expires_at) > utc(current.expires_at):
                valid[item.finding_id] = item
    expiry = min(now + timedelta(minutes=15), deadline)
    scores = []
    context = Context(project.criticality, project.exposure, release.environment)
    for finding in findings:
        scored = score_finding(finding.severity, finding.cvss, context)
        scores.append(scored.score)
        if finding.category == "gitleaks:secrets":
            add("secret_detected", "BLOCK", finding.fingerprint)
        elif finding.severity == "critical":
            add("critical_finding", "BLOCK", finding.fingerprint)
        elif finding.severity == "unknown":
            add("unknown_severity", "BLOCK", finding.fingerprint)
        elif scored.score >= rules.block_at:
            exception = valid.get(finding.id)
            if exception:
                add("risk_exception_applied", "WARN", finding.fingerprint, exception.id)
                expiry = min(expiry, utc(exception.expires_at))
            else:
                add("risk_threshold_exceeded", "BLOCK", finding.fingerprint)
        elif scored.score >= rules.warn_at:
            add("risk_warning_threshold", "WARN", finding.fingerprint)
    actions = {r["action"] for r in reasons.values()}
    decision = "BLOCK" if "BLOCK" in actions else "WARN" if "WARN" in actions else "PASS"
    # Blocked decisions are historical only; a stale scan must never get an expiry in the past.
    expires = now if decision == "BLOCK" else expiry
    return Outcome(
        decision,
        max(scores, default=0) if findings or state == "collected" else None,
        list(reasons.values()),
        states,
        expires,
    )
