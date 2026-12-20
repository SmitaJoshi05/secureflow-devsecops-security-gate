"""Create immutable and idempotent assessment snapshots from persisted findings."""

import hashlib
import json
from dataclasses import asdict
from uuid import UUID

from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth.access import audit
from app.auth.security import now
from app.models import Finding, FindingRisk, Project, RiskAssessment, ScanRun
from app.risk.scoring import (
    LEVELS,
    MODEL_VERSION,
    SEVERITY_BASE,
    Context,
    coverage,
    level,
    score_finding,
)


def assess(
    db: Session,
    request: Request,
    project: Project,
    scan: ScanRun,
    environment: str,
    actor_id: UUID,
    actor_kind: str,
) -> tuple[RiskAssessment, bool]:
    if scan.project_id != project.id:
        raise HTTPException(404, "Scan not found")
    if project.status != "active":
        raise HTTPException(409, "Project is archived")
    if environment not in project.environments:
        raise HTTPException(422, "Environment not registered for project")
    context = Context(project.criticality, project.exposure, environment)
    key = hashlib.sha256(
        json.dumps({"version": MODEL_VERSION, **asdict(context)}, sort_keys=True).encode()
    ).hexdigest()
    query = select(RiskAssessment).where(
        RiskAssessment.scan_id == scan.id, RiskAssessment.context_sha256 == key
    )
    existing = db.scalar(query)
    if existing is not None:
        return existing, True
    findings = list(db.scalars(select(Finding).where(Finding.scan_id == scan.id)))
    if len(findings) != scan.finding_count:
        raise HTTPException(409, "Scan finding count inconsistent")
    evidence, states = coverage(scan.executions, scan.status)
    counts = dict.fromkeys(LEVELS, 0)
    severities = dict.fromkeys((*SEVERITY_BASE, "unknown"), 0)
    results = []
    for finding in findings:
        result = score_finding(finding.severity, finding.cvss, context)
        counts[result.level] += 1
        severities[finding.severity] += 1
        results.append((finding.id, result))
    highest = max((result.score for _, result in results), default=None)
    if highest is None:
        highest = 0 if evidence == "collected" else None
        risk_level = "none" if highest == 0 else "unknown"
    else:
        risk_level = level(highest)
    assessment = RiskAssessment(
        created_at=now(),
        scan_id=scan.id,
        model_version=MODEL_VERSION,
        context_sha256=key,
        criticality=context.criticality,
        exposure=context.exposure,
        environment=environment,
        evidence_state=evidence,
        coverage=states,
        risk_score=highest,
        risk_level=risk_level,
        finding_count=len(findings),
        estimated_count=sum(result.estimated for _, result in results),
        severity_counts=severities,
        risk_counts=counts,
    )
    try:
        db.add(assessment)
        db.flush()
        db.add_all(
            [
                FindingRisk(
                    assessment_id=assessment.id,
                    finding_id=fid,
                    score=result.score,
                    level=result.level,
                    estimated=result.estimated,
                    rationale=result.rationale,
                )
                for fid, result in results
            ]
        )
        audit(
            db,
            request,
            "risk.assessed",
            actor_id=actor_id,
            actor_kind=actor_kind,
            resource_type="risk_assessment",
            resource_id=assessment.id,
            project_id=project.id,
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        existing = db.scalar(query)
        if existing is not None:
            return existing, True
        raise HTTPException(409, "Assessment could not be stored") from None
    return assessment, False
