"""Project-scoped dashboard summaries over persisted security evidence."""

from uuid import UUID

from fastapi import APIRouter, Request
from sqlalchemy import func, select

from app.auth.access import DB, Human, project_access
from app.models import Finding, GateDecision, RiskAssessment, ScanRun
from app.schemas.dashboard import Overview
from app.schemas.gate import DecisionOut
from app.schemas.risk import RiskOut
from app.schemas.scans import ScanOut

router = APIRouter(tags=["dashboard"])


@router.get("/projects/{project_id}/overview", response_model=Overview)
def overview(project_id: UUID, request: Request, human: Human, db: DB) -> Overview:
    project_access(project_id, request, db, human)
    total = db.scalar(
        select(func.count()).select_from(ScanRun).where(ScanRun.project_id == project_id)
    )
    scan = db.scalar(
        select(ScanRun)
        .where(ScanRun.project_id == project_id)
        .order_by(ScanRun.created_at.desc(), ScanRun.id.desc())
        .limit(1)
    )
    if scan is None:
        return Overview(
            total_scans=total or 0,
            latest_scan=None,
            severity_counts={},
            latest_assessment=None,
            latest_decision=None,
            decision_counts={},
        )
    severity = {
        key: count
        for key, count in db.execute(
            select(Finding.severity, func.count(Finding.id))
            .where(Finding.scan_id == scan.id)
            .group_by(Finding.severity)
        ).all()
    }
    assessment = db.scalar(
        select(RiskAssessment)
        .where(RiskAssessment.scan_id == scan.id)
        .order_by(RiskAssessment.created_at.desc(), RiskAssessment.id.desc())
        .limit(1)
    )
    decision = db.scalar(
        select(GateDecision)
        .where(GateDecision.scan_id == scan.id, GateDecision.project_id == project_id)
        .order_by(GateDecision.created_at.desc(), GateDecision.id.desc())
        .limit(1)
    )
    counts = {
        key: count
        for key, count in db.execute(
            select(GateDecision.decision, func.count(GateDecision.id))
            .where(GateDecision.scan_id == scan.id, GateDecision.project_id == project_id)
            .group_by(GateDecision.decision)
        ).all()
    }
    return Overview(
        total_scans=total or 0,
        latest_scan=ScanOut.model_validate(scan),
        severity_counts=severity,
        latest_assessment=RiskOut.model_validate(assessment) if assessment else None,
        latest_decision=DecisionOut.model_validate(decision) if decision else None,
        decision_counts=counts,
    )
