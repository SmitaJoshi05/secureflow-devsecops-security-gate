from datetime import timedelta
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.api.scans import authorized_scan
from app.auth.access import (
    DB,
    Admin,
    Human,
    Integration,
    audit,
    project_access,
    require_integration_scope,
)
from app.auth.security import now
from app.gate.engine import GATE_VERSION, default_policy, evaluate, protected_finding
from app.models import Finding, GateDecision, GateException, GatePolicy, Project, ScanRun
from app.models.sbom import SBOM
from app.risk.scoring import MODEL_VERSION
from app.schemas.gate import (
    DecisionOut,
    ExceptionCreate,
    ExceptionOut,
    PolicyCreate,
    PolicyOut,
    PolicyPreview,
    PolicyRules,
    PreviewOut,
    Release,
)
from app.schemas.identity import Environment

router = APIRouter(tags=["deployment-gate"])
PROJECT = "/projects/{project_id}"
POLICY = PROJECT + "/gate-policies/{environment}"
SCAN = PROJECT + "/scans/{scan_id}"


def locked_project(project_id: UUID, db: DB) -> Project:
    project = db.scalar(
        select(Project)
        .where(Project.id == project_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if project is None:
        raise HTTPException(404, "Project not found")
    return project


def require_environment(project: Project, environment: str, *, active: bool = True) -> None:
    if active and project.status != "active":
        raise HTTPException(409, "Project is archived")
    if environment not in project.environments:
        raise HTTPException(422, "Environment not registered for project")


def current_policy(project_id: UUID, environment: str, db: DB) -> PolicyOut:
    policy = db.scalar(
        select(GatePolicy)
        .where(GatePolicy.project_id == project_id, GatePolicy.environment == environment)
        .order_by(GatePolicy.version.desc())
        .limit(1)
    )
    return PolicyOut(
        project_id=project_id,
        environment=environment,
        version=policy.version if policy else 0,
        rules=PolicyRules.model_validate(policy.rules) if policy else default_policy(environment),
    )


@router.get(POLICY, response_model=PolicyOut)
def get_policy(
    project_id: UUID, environment: Environment, request: Request, human: Human, db: DB
) -> PolicyOut:
    project = project_access(project_id, request, db, human)
    require_environment(project, environment, active=False)
    return current_policy(project_id, environment, db)


@router.get(POLICY + "/versions", response_model=list[PolicyOut])
def policy_history(
    project_id: UUID,
    environment: Environment,
    request: Request,
    human: Human,
    db: DB,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> list[PolicyOut]:
    project_access(project_id, request, db, human)
    return [
        PolicyOut(
            project_id=project_id,
            environment=environment,
            version=p.version,
            rules=PolicyRules.model_validate(p.rules),
        )
        for p in db.scalars(
            select(GatePolicy)
            .where(GatePolicy.project_id == project_id, GatePolicy.environment == environment)
            .order_by(GatePolicy.version.desc())
            .limit(limit)
            .offset(offset)
        )
    ]


@router.post(POLICY, response_model=PolicyOut, status_code=201)
def create_policy(
    project_id: UUID,
    environment: Environment,
    payload: PolicyCreate,
    request: Request,
    human: Admin,
    db: DB,
) -> PolicyOut:
    project = locked_project(project_id, db)
    require_environment(project, environment)
    previous = current_policy(project_id, environment, db)
    if previous.version != payload.expected_version:
        raise HTTPException(409, "Policy version has changed")
    rules = PolicyRules.model_validate(payload.model_dump(exclude={"expected_version"}))
    row = GatePolicy(
        project_id=project_id,
        environment=environment,
        version=previous.version + 1,
        rules=rules.model_dump(),
        created_by=human.user.id,
    )
    try:
        db.add(row)
        db.flush()
        audit(
            db,
            request,
            "gate.policy_created",
            actor_id=human.user.id,
            resource_type="gate_policy",
            resource_id=row.id,
            project_id=project_id,
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Policy version has changed") from None
    return PolicyOut(
        project_id=project_id, environment=environment, version=row.version, rules=rules
    )


def scan_for_project(project_id: UUID, scan_id: UUID, db: DB) -> ScanRun:
    scan = db.scalar(select(ScanRun).where(ScanRun.id == scan_id, ScanRun.project_id == project_id))
    if scan is None:
        raise HTTPException(404, "Scan not found")
    return scan


@router.post(POLICY + "/preview", response_model=PreviewOut)
def preview_policy(
    project_id: UUID,
    environment: Environment,
    payload: PolicyPreview,
    request: Request,
    human: Admin,
    db: DB,
) -> PreviewOut:
    project = project_access(project_id, request, db, human)
    require_environment(project, environment)
    previous = current_policy(project_id, environment, db)
    if previous.version != payload.expected_version:
        raise HTTPException(409, "Policy version has changed")
    scan = scan_for_project(project_id, payload.scan_id, db)
    if not scan.commit_sha or not scan.branch:
        raise HTTPException(422, "Scan must have release identity")
    release = Release(
        environment=environment,
        commit_sha=scan.commit_sha,
        branch=scan.branch,
        image_reference=scan.image_reference,
        archive_sha256=scan.archive_sha256,
    )
    rules = PolicyRules.model_validate(payload.model_dump(exclude={"expected_version", "scan_id"}))
    findings = list(
        db.scalars(select(Finding).where(Finding.scan_id == scan.id).order_by(Finding.fingerprint))
    )
    has_sbom = (
        db.scalar(select(SBOM.id).where(SBOM.scan_id == scan.id, SBOM.component_count > 0).limit(1))
        is not None
    )
    # Proposed policies have no exceptions; never persist a preview as a gate decision.
    version = previous.version + 1
    result = evaluate(
        project, scan, release, rules, findings, [], version, now(), sbom_present=has_sbom
    )
    return PreviewOut(
        scan_id=scan.id,
        policy_version=version,
        decision=result.decision,
        risk_score=result.score,
        reasons=result.reasons,
        coverage=result.coverage,
    )


@router.post(SCAN + "/gate-exceptions", response_model=ExceptionOut, status_code=201)
def create_exception(
    project_id: UUID,
    scan_id: UUID,
    payload: ExceptionCreate,
    request: Request,
    human: Admin,
    db: DB,
) -> GateException:
    project = locked_project(project_id, db)
    require_environment(project, payload.environment)
    scan_for_project(project_id, scan_id, db)
    finding = db.scalar(
        select(Finding).where(Finding.id == payload.finding_id, Finding.scan_id == scan_id)
    )
    if finding is None:
        raise HTTPException(404, "Finding not found")
    if protected_finding(finding):
        raise HTTPException(
            422, "Critical, secret and unknown-severity findings cannot be excepted"
        )
    policy = current_policy(project_id, payload.environment, db)
    stamp = now()
    active = list(
        db.scalars(
            select(GateException)
            .where(
                GateException.scan_id == scan_id,
                GateException.environment == payload.environment,
                GateException.policy_version == policy.version,
                GateException.revoked_at.is_(None),
                GateException.expires_at > stamp,
            )
            .limit(101)
        )
    )
    if len(active) >= 100 or any(e.finding_id == finding.id for e in active):
        raise HTTPException(409, "Active exception already exists or limit reached")
    row = GateException(
        scan_id=scan_id,
        finding_id=finding.id,
        environment=payload.environment,
        policy_version=policy.version,
        justification=payload.justification,
        created_by=human.user.id,
        expires_at=stamp + timedelta(hours=payload.expires_in_hours),
    )
    db.add(row)
    db.flush()
    audit(
        db,
        request,
        "gate.exception_created",
        actor_id=human.user.id,
        resource_type="gate_exception",
        resource_id=row.id,
        project_id=project_id,
    )
    db.commit()
    return row


@router.get(SCAN + "/gate-exceptions", response_model=list[ExceptionOut])
def exceptions(
    project_id: UUID,
    scan_id: UUID,
    request: Request,
    human: Human,
    db: DB,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> list[GateException]:
    authorized_scan(project_id, scan_id, request, human, db)
    return list(
        db.scalars(
            select(GateException)
            .where(GateException.scan_id == scan_id)
            .order_by(GateException.created_at.desc(), GateException.id)
            .limit(limit)
            .offset(offset)
        )
    )


@router.delete(SCAN + "/gate-exceptions/{exception_id}", status_code=204)
def revoke(
    project_id: UUID, scan_id: UUID, exception_id: UUID, request: Request, human: Admin, db: DB
) -> None:
    locked_project(project_id, db)
    scan_for_project(project_id, scan_id, db)
    row = db.scalar(
        select(GateException).where(
            GateException.id == exception_id, GateException.scan_id == scan_id
        )
    )
    if row is None:
        raise HTTPException(404, "Exception not found")
    if row.revoked_at is None:
        row.revoked_at = now()
        audit(
            db,
            request,
            "gate.exception_revoked",
            actor_id=human.user.id,
            resource_type="gate_exception",
            resource_id=row.id,
            project_id=project_id,
        )
        db.commit()


@router.post(
    "/integrations" + SCAN + "/gate-decisions", response_model=DecisionOut, status_code=201
)
def decide(
    project_id: UUID,
    scan_id: UUID,
    payload: Release,
    request: Request,
    integration: Integration,
    db: DB,
) -> GateDecision:
    require_integration_scope(integration, project_id, "scan:evaluate", db, request)
    project = locked_project(project_id, db)
    require_environment(project, payload.environment)
    scan = scan_for_project(project_id, scan_id, db)
    policy = current_policy(project_id, payload.environment, db)
    stamp = now()
    findings = list(
        db.scalars(select(Finding).where(Finding.scan_id == scan_id).order_by(Finding.fingerprint))
    )
    active = list(
        db.scalars(
            select(GateException)
            .where(
                GateException.scan_id == scan_id,
                GateException.environment == payload.environment,
                GateException.policy_version == policy.version,
                GateException.revoked_at.is_(None),
                GateException.expires_at > stamp,
            )
            .order_by(GateException.id)
        )
    )
    inventories = list(db.scalars(select(SBOM).where(SBOM.scan_id == scan_id)))
    result = evaluate(
        project,
        scan,
        payload,
        policy.rules,
        findings,
        active,
        policy.version,
        stamp,
        sbom_present=any(item.component_count > 0 for item in inventories),
    )
    row = GateDecision(
        project_id=project_id,
        scan_id=scan_id,
        credential_id=integration.id,
        environment=payload.environment,
        policy_version=policy.version,
        policy_snapshot=policy.rules.model_dump(),
        release=payload.model_dump(),
        context={
            "model_version": MODEL_VERSION,
            "gate_version": GATE_VERSION,
            "criticality": project.criticality,
            "exposure": project.exposure,
            "default_branch": project.default_branch,
            "bundle_sha256": scan.bundle_sha256,
            "sboms": [
                {
                    "format": item.format,
                    "sha256": item.sha256,
                    "component_count": item.component_count,
                }
                for item in sorted(inventories, key=lambda item: item.format)
            ],
        },
        decision=result.decision,
        risk_score=result.score,
        reasons=result.reasons,
        coverage=result.coverage,
        created_at=stamp,
        expires_at=result.expires_at,
    )
    db.add(row)
    db.flush()
    audit(
        db,
        request,
        "gate.evaluated",
        actor_id=integration.id,
        actor_kind="integration",
        resource_type="gate_decision",
        resource_id=row.id,
        project_id=project_id,
    )
    db.commit()
    return row


@router.get(SCAN + "/gate-decisions", response_model=list[DecisionOut])
def decisions(
    project_id: UUID,
    scan_id: UUID,
    request: Request,
    human: Human,
    db: DB,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> list[GateDecision]:
    authorized_scan(project_id, scan_id, request, human, db)
    return list(
        db.scalars(
            select(GateDecision)
            .where(GateDecision.scan_id == scan_id)
            .order_by(GateDecision.created_at.desc(), GateDecision.id)
            .limit(limit)
            .offset(offset)
        )
    )


@router.get(SCAN + "/gate-decisions/{decision_id}", response_model=DecisionOut)
def decision_detail(
    project_id: UUID, scan_id: UUID, decision_id: UUID, request: Request, human: Human, db: DB
) -> GateDecision:
    authorized_scan(project_id, scan_id, request, human, db)
    row = db.scalar(
        select(GateDecision).where(
            GateDecision.project_id == project_id,
            GateDecision.scan_id == scan_id,
            GateDecision.id == decision_id,
        )
    )
    if row is None:
        raise HTTPException(404, "Decision not found")
    return row
