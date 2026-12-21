from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request, Response
from sqlalchemy import select

from app.api.scans import authorized_scan
from app.auth.access import DB, Human, Integration, audit, project_access, require_integration_scope
from app.models import Finding, FindingRisk, Project, RiskAssessment, ScanRun
from app.risk.service import assess
from app.schemas.risk import FindingRiskOut, RankedFindingOut, RiskCreate, RiskOut
from app.schemas.scans import FindingOut

router = APIRouter(tags=["risk"])
PATH = "/projects/{project_id}/scans/{scan_id}/risk-assessments"


@router.post(PATH, response_model=RiskOut, status_code=201, responses={200: {"model": RiskOut}})
def create_assessment(
    project_id: UUID,
    scan_id: UUID,
    payload: RiskCreate,
    request: Request,
    response: Response,
    human: Human,
    db: DB,
) -> RiskAssessment:
    project = project_access(project_id, request, db, human)
    if human.user.role not in {"admin", "analyst"}:
        audit(
            db,
            request,
            "risk.authorization_denied",
            actor_id=human.user.id,
            resource_type="scan",
            resource_id=scan_id,
            project_id=project_id,
            outcome="denied",
        )
        db.commit()
        raise HTTPException(403, "Analyst or administrator permission required")
    scan = db.scalar(select(ScanRun).where(ScanRun.id == scan_id, ScanRun.project_id == project_id))
    if scan is None:
        raise HTTPException(404, "Scan not found")
    result, replay = assess(db, request, project, scan, payload.environment, human.user.id, "human")
    if replay:
        response.status_code = 200
    return result


@router.post(
    "/integrations" + PATH,
    response_model=RiskOut,
    status_code=201,
    responses={200: {"model": RiskOut}},
)
def integration_assessment(
    project_id: UUID,
    scan_id: UUID,
    payload: RiskCreate,
    request: Request,
    response: Response,
    integration: Integration,
    db: DB,
) -> RiskAssessment:
    require_integration_scope(integration, project_id, "scan:evaluate", db, request)
    project = db.get(Project, project_id)
    scan = db.scalar(select(ScanRun).where(ScanRun.id == scan_id, ScanRun.project_id == project_id))
    if project is None or scan is None:
        raise HTTPException(404, "Scan not found")
    result, replay = assess(
        db, request, project, scan, payload.environment, integration.id, "integration"
    )
    if replay:
        response.status_code = 200
    return result


@router.get(PATH, response_model=list[RiskOut])
def assessments(
    project_id: UUID,
    scan_id: UUID,
    request: Request,
    human: Human,
    db: DB,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> list[RiskAssessment]:
    authorized_scan(project_id, scan_id, request, human, db)
    return list(
        db.scalars(
            select(RiskAssessment)
            .where(RiskAssessment.scan_id == scan_id)
            .order_by(RiskAssessment.created_at.desc(), RiskAssessment.id)
            .limit(limit)
            .offset(offset)
        )
    )


def authorized_assessment(
    project_id: UUID, scan_id: UUID, assessment_id: UUID, request: Request, human: Human, db: DB
) -> RiskAssessment:
    authorized_scan(project_id, scan_id, request, human, db)
    result = db.scalar(
        select(RiskAssessment).where(
            RiskAssessment.id == assessment_id, RiskAssessment.scan_id == scan_id
        )
    )
    if result is None:
        raise HTTPException(404, "Risk assessment not found")
    return result


@router.get(PATH + "/{assessment_id}", response_model=RiskOut)
def assessment_detail(
    project_id: UUID, scan_id: UUID, assessment_id: UUID, request: Request, human: Human, db: DB
) -> RiskAssessment:
    return authorized_assessment(project_id, scan_id, assessment_id, request, human, db)


@router.get(PATH + "/{assessment_id}/findings", response_model=list[RankedFindingOut])
def ranked_findings(
    project_id: UUID,
    scan_id: UUID,
    assessment_id: UUID,
    request: Request,
    human: Human,
    db: DB,
    finding_id: UUID | None = None,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> list[RankedFindingOut]:
    authorized_assessment(project_id, scan_id, assessment_id, request, human, db)
    query = (
        select(FindingRisk, Finding)
        .join(Finding, Finding.id == FindingRisk.finding_id)
        .where(FindingRisk.assessment_id == assessment_id, Finding.scan_id == scan_id)
    )
    if finding_id is not None:
        query = query.where(Finding.id == finding_id)
    rows = db.execute(
        query.order_by(FindingRisk.score.desc(), Finding.fingerprint).limit(limit).offset(offset)
    )
    return [
        RankedFindingOut(
            **FindingRiskOut.model_validate(risk).model_dump(),
            finding=FindingOut.model_validate(finding),
        )
        for risk, finding in rows
    ]
