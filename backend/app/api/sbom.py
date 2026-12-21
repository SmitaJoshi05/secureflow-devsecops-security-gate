from collections import Counter
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request, Response
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError

from app.api.gate import locked_project, scan_for_project
from app.api.scans import authorized_scan
from app.auth.access import DB, Human, Integration, audit, require_integration_scope
from app.auth.security import now
from app.models import Finding
from app.models.sbom import SBOM, Component
from app.scanning.sbom import normalize
from app.schemas.sbom import ComponentOut, SBOMOut, SBOMUpload

router = APIRouter(tags=["software-inventory"])
PATH = "/projects/{project_id}/scans/{scan_id}/sboms"


@router.post(
    "/integrations" + PATH,
    response_model=SBOMOut,
    status_code=201,
    responses={200: {"model": SBOMOut}},
)
def submit(
    project_id: UUID,
    scan_id: UUID,
    payload: SBOMUpload,
    request: Request,
    response: Response,
    integration: Integration,
    db: DB,
) -> SBOM:
    require_integration_scope(integration, project_id, "scan:submit", db, request)
    project = locked_project(project_id, db)
    if project.status != "active":
        raise HTTPException(409, "Project is archived")
    scan = scan_for_project(project_id, scan_id, db)
    if (
        scan.status != "complete"
        or scan.commit_sha != payload.commit_sha
        or scan.branch != payload.branch
        or scan.archive_sha256 != payload.archive_sha256
        or scan.image_reference != payload.image_reference
    ):
        raise HTTPException(422, "Inventory release identity mismatch")
    try:
        version, packages = normalize(payload)
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError):
        raise HTTPException(422, "Invalid inventory") from None
    query = select(SBOM).where(SBOM.scan_id == scan_id, SBOM.format == payload.format)
    existing = db.scalar(query)
    if existing is not None:
        if existing.sha256 != payload.sha256:
            raise HTTPException(409, "Inventory already exists for this scan and format")
        response.status_code = 200
        return existing
    category = (
        "trivy:container" if scan.archive_sha256 or scan.image_reference else "trivy:dependency"
    )
    counts = Counter(
        (finding.package, finding.installed_version)
        for finding in db.scalars(
            select(Finding).where(Finding.scan_id == scan_id, Finding.category == category)
        )
        if finding.package and finding.installed_version
    )
    matches = [counts[(p.name, p.version)] if p.version else 0 for p in packages]
    row = SBOM(
        scan_id=scan_id,
        credential_id=integration.id,
        format=payload.format,
        spec_version=version,
        sha256=payload.sha256,
        component_count=len(packages),
        matched_count=sum(count > 0 for count in matches),
        created_at=now(),
    )
    try:
        db.add(row)
        db.flush()
        db.add_all(
            [
                Component(
                    sbom_id=row.id,
                    name=p.name,
                    version=p.version,
                    purl=p.purl,
                    licenses=list(p.licenses),
                    matched_findings=count,
                )
                for p, count in zip(packages, matches, strict=True)
            ]
        )
        audit(
            db,
            request,
            "sbom.ingested",
            actor_id=integration.id,
            actor_kind="integration",
            resource_type="sbom",
            resource_id=row.id,
            project_id=project_id,
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        existing = db.scalar(query)
        if existing is not None and existing.sha256 == payload.sha256:
            response.status_code = 200
            return existing
        raise HTTPException(409, "Inventory already exists") from None
    return row


@router.get(PATH, response_model=list[SBOMOut])
def inventories(
    project_id: UUID, scan_id: UUID, request: Request, human: Human, db: DB
) -> list[SBOM]:
    authorized_scan(project_id, scan_id, request, human, db)
    return list(db.scalars(select(SBOM).where(SBOM.scan_id == scan_id).order_by(SBOM.format)))


@router.get(PATH + "/{sbom_id}/components", response_model=list[ComponentOut])
def components(
    project_id: UUID,
    scan_id: UUID,
    sbom_id: UUID,
    request: Request,
    human: Human,
    db: DB,
    q: str | None = Query(None, max_length=160),
    matched: bool = False,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> list[Component]:
    authorized_scan(project_id, scan_id, request, human, db)
    if db.scalar(select(SBOM.id).where(SBOM.id == sbom_id, SBOM.scan_id == scan_id)) is None:
        raise HTTPException(404, "Inventory not found")
    query = select(Component).where(Component.sbom_id == sbom_id)
    if q:
        query = query.where(
            or_(
                Component.name.icontains(q, autoescape=True),
                Component.purl.icontains(q, autoescape=True),
            )
        )
    if matched:
        query = query.where(Component.matched_findings > 0)
    return list(
        db.scalars(
            query.order_by(Component.name, Component.version, Component.id)
            .offset(offset)
            .limit(limit)
        )
    )
