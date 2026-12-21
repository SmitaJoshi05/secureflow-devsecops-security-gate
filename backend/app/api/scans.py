from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError

from app.auth.access import DB, Human, Integration, audit, project_access, require_integration_scope
from app.auth.security import now
from app.models import Finding, ScanRun
from app.scanning.normalize import normalize_bundle, read_json
from app.schemas.scans import Bundle, FindingOccurrence, FindingOut, Kind, ScanOut

router = APIRouter(tags=["scans"])


async def payload(request: Request) -> Bundle:
    if request.headers.get("content-type", "").split(";", 1)[0].lower() != "application/json":
        raise HTTPException(415, "Expected JSON bundle")
    try:
        return Bundle.model_validate(read_json(await request.body()))
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise HTTPException(422, "Invalid scan bundle") from None


@router.post(
    "/projects/{project_id}/scans",
    response_model=ScanOut,
    status_code=201,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": Bundle.model_json_schema()}},
        }
    },
    responses={200: {"model": ScanOut, "description": "Identical bundle already ingested"}},
)
def submit(
    project_id: UUID,
    request: Request,
    response: Response,
    integration: Integration,
    db: DB,
    bundle: Annotated[Bundle, Depends(payload)],
) -> ScanRun:
    require_integration_scope(integration, project_id, "scan:submit", db, request)
    try:
        result = normalize_bundle(bundle)
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise HTTPException(422, "Invalid or inconsistent scan bundle") from None
    manifest = result.manifest
    query = select(ScanRun).where(
        ScanRun.project_id == project_id, ScanRun.client_run_id == manifest.run_id
    )

    def existing(run: ScanRun) -> ScanRun:
        if run.bundle_sha256 != result.digest:
            raise HTTPException(409, "Run ID already used for different evidence")
        response.status_code = 200
        return run

    previous = db.scalar(query)
    if previous is not None:
        return existing(previous)
    scan = ScanRun(
        created_at=now(),
        project_id=project_id,
        credential_id=integration.id,
        client_run_id=manifest.run_id,
        bundle_sha256=result.digest,
        status=manifest.status,
        commit_sha=manifest.commit_sha,
        branch=manifest.branch,
        image_reference=manifest.image_reference,
        archive_sha256=manifest.archive_sha256,
        semgrep_rules_sha256=manifest.semgrep_rules_sha256,
        started_at=manifest.started_at,
        finished_at=manifest.finished_at,
        executions=[e.model_dump(mode="json") for e in manifest.executions],
        finding_count=len(result.findings),
    )
    try:
        db.add(scan)
        db.flush()
        db.add_all([Finding(scan_id=scan.id, **row) for row in result.findings])
        audit(
            db,
            request,
            "scan.ingested",
            actor_id=integration.id,
            actor_kind="integration",
            resource_type="scan",
            resource_id=scan.id,
            project_id=project_id,
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        previous = db.scalar(query)
        if previous is not None:
            return existing(previous)
        raise HTTPException(409, "Scan could not be stored") from None
    return scan


@router.get("/projects/{project_id}/scans", response_model=list[ScanOut])
def scans(
    project_id: UUID,
    request: Request,
    human: Human,
    db: DB,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    status: Literal["complete", "error"] | None = None,
    q: str | None = Query(None, max_length=255),
) -> list[ScanRun]:
    project_access(project_id, request, db, human)
    query = select(ScanRun).where(ScanRun.project_id == project_id)
    if status:
        query = query.where(ScanRun.status == status)
    if q:
        query = query.where(
            or_(
                ScanRun.branch.icontains(q, autoescape=True),
                ScanRun.commit_sha.icontains(q, autoescape=True),
            )
        )
    return list(
        db.scalars(
            query.order_by(ScanRun.created_at.desc(), ScanRun.id.desc()).limit(limit).offset(offset)
        )
    )


def authorized_scan(
    project_id: UUID, scan_id: UUID, request: Request, human: Human, db: DB
) -> ScanRun:
    project_access(project_id, request, db, human)
    scan = db.scalar(select(ScanRun).where(ScanRun.id == scan_id, ScanRun.project_id == project_id))
    if scan is None:
        raise HTTPException(404, "Scan not found")
    return scan


@router.get("/projects/{project_id}/scans/{scan_id}", response_model=ScanOut)
def scan_detail(project_id: UUID, scan_id: UUID, request: Request, human: Human, db: DB) -> ScanRun:
    return authorized_scan(project_id, scan_id, request, human, db)


@router.get("/projects/{project_id}/scans/{scan_id}/findings", response_model=list[FindingOut])
def findings(
    project_id: UUID,
    scan_id: UUID,
    request: Request,
    human: Human,
    db: DB,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    severity: Literal["critical", "high", "medium", "low", "info", "unknown"] | None = None,
    category: Kind | None = None,
    q: str | None = Query(None, max_length=160),
) -> list[Finding]:
    authorized_scan(project_id, scan_id, request, human, db)
    query = select(Finding).where(Finding.scan_id == scan_id)
    if severity:
        query = query.where(Finding.severity == severity)
    if category:
        query = query.where(Finding.category == category)
    if q:
        query = query.where(
            or_(
                Finding.rule_id.icontains(q, autoescape=True),
                Finding.target.icontains(q, autoescape=True),
                Finding.package.icontains(q, autoescape=True),
            )
        )
    return list(db.scalars(query.order_by(Finding.fingerprint).limit(limit).offset(offset)))


@router.get(
    "/projects/{project_id}/scans/{scan_id}/findings/{finding_id}/history",
    response_model=list[FindingOccurrence],
)
def finding_history(
    project_id: UUID,
    scan_id: UUID,
    finding_id: UUID,
    request: Request,
    human: Human,
    db: DB,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> list[FindingOccurrence]:
    scan = authorized_scan(project_id, scan_id, request, human, db)
    finding = db.scalar(select(Finding).where(Finding.id == finding_id, Finding.scan_id == scan_id))
    if finding is None:
        raise HTTPException(404, "Finding not found")
    rows = db.execute(
        select(ScanRun, Finding)
        .join(Finding, Finding.scan_id == ScanRun.id)
        .where(
            ScanRun.project_id == project_id,
            ScanRun.branch == scan.branch,
            Finding.fingerprint == finding.fingerprint,
        )
        .order_by(ScanRun.created_at.desc(), ScanRun.id.desc())
        .offset(offset)
        .limit(limit)
    )
    return [
        FindingOccurrence(
            scan_id=r.id,
            finding_id=f.id,
            created_at=r.created_at,
            commit_sha=r.commit_sha,
            severity=f.severity,
            occurrences=f.occurrences,
        )
        for r, f in rows
    ]
