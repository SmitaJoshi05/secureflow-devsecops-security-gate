from collections import Counter
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError

from app.api.gate import scan_for_project
from app.api.scans import authorized_scan
from app.auth.access import DB, Human, Integration, audit, lock_project, require_integration_scope
from app.auth.security import now
from app.models import Finding, ScanRun
from app.models.sbom import SBOM, Component
from app.scanning.normalize import read_json
from app.scanning.sbom import normalize
from app.schemas.sbom import ComponentOut, InventoryChanges, SBOMOut, SBOMUpload

router = APIRouter(tags=["software-inventory"])
PATH = "/projects/{project_id}/scans/{scan_id}/sboms"


async def inventory_payload(request: Request) -> SBOMUpload:
    if request.headers.get("content-type", "").split(";", 1)[0].lower() != "application/json":
        raise HTTPException(415, "Expected JSON inventory")
    try:
        return SBOMUpload.model_validate(read_json(await request.body()))
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise HTTPException(422, "Invalid inventory") from None


@router.post(
    "/integrations" + PATH,
    response_model=SBOMOut,
    status_code=201,
    responses={200: {"model": SBOMOut}},
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": SBOMUpload.model_json_schema()}},
        }
    },
)
def submit(
    project_id: UUID,
    scan_id: UUID,
    request: Request,
    response: Response,
    integration: Integration,
    db: DB,
    payload: Annotated[SBOMUpload, Depends(inventory_payload)],
) -> SBOM:
    require_integration_scope(integration, project_id, "sbom:submit", db, request)
    project = lock_project(project_id, db)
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


@router.get(PATH + "/{sbom_id}/changes", response_model=InventoryChanges)
def changes(
    project_id: UUID,
    scan_id: UUID,
    sbom_id: UUID,
    request: Request,
    human: Human,
    db: DB,
    kind: Literal["added", "removed"] = "added",
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> InventoryChanges:
    scan = authorized_scan(project_id, scan_id, request, human, db)
    document = db.scalar(select(SBOM).where(SBOM.id == sbom_id, SBOM.scan_id == scan_id))
    if document is None:
        raise HTTPException(404, "Inventory not found")
    # Compare previous inventory of identical format and source/container scope on this branch.
    baseline = None
    if scan.branch:
        baseline = db.scalar(
            select(SBOM)
            .join(ScanRun, ScanRun.id == SBOM.scan_id)
            .where(
                ScanRun.project_id == project_id,
                ScanRun.branch == scan.branch,
                ScanRun.status == "complete",
                ScanRun.created_at < scan.created_at,
                SBOM.format == document.format,
                ScanRun.archive_sha256.is_(None) == (scan.archive_sha256 is None),
                ScanRun.image_reference.is_(None) == (scan.image_reference is None),
            )
            .order_by(ScanRun.created_at.desc(), ScanRun.id.desc())
            .limit(1)
        )
    if baseline is None:
        return InventoryChanges(
            baseline_scan_id=None, baseline_sbom_id=None, added_count=0, removed_count=0, rows=[]
        )

    def index(doc: SBOM) -> dict[tuple[str, str, str], Component]:
        return {
            (c.name, c.version or "", c.purl or ""): c
            for c in db.scalars(select(Component).where(Component.sbom_id == doc.id))
        }

    latest, previous = index(document), index(baseline)
    added, removed = (
        sorted(latest.keys() - previous.keys()),
        sorted(previous.keys() - latest.keys()),
    )
    keys, source = (added, latest) if kind == "added" else (removed, previous)
    return InventoryChanges(
        baseline_scan_id=baseline.scan_id,
        baseline_sbom_id=baseline.id,
        added_count=len(added),
        removed_count=len(removed),
        rows=[ComponentOut.model_validate(source[k]) for k in keys[offset : offset + limit]],
    )
