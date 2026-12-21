from collections.abc import Iterator
from dataclasses import dataclass
from secrets import compare_digest
from typing import Annotated
from uuid import UUID

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.security import digest, now
from app.core.config import Settings
from app.models import AuditEvent, IntegrationCredential, Project, ProjectMember, User, UserSession

SESSION_COOKIE = "sf_session"
CSRF_COOKIE = "sf_csrf"


def cookie_name(name: str, request: Request) -> str:
    return f"__Host-{name}" if settings(request).secure_cookies else name


def database(request: Request) -> Iterator[Session]:
    with Session(request.app.state.engine, expire_on_commit=False) as db:
        yield db


DB = Annotated[Session, Depends(database)]


def settings(request: Request) -> Settings:
    value: Settings = request.app.state.settings
    return value


def audit(
    db: Session,
    request: Request,
    action: str,
    *,
    actor_id: UUID | None = None,
    actor_kind: str = "human",
    resource_type: str = "session",
    resource_id: UUID | None = None,
    project_id: UUID | None = None,
    outcome: str = "success",
) -> None:
    db.add(
        AuditEvent(
            actor_id=actor_id,
            actor_kind=actor_kind,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            project_id=project_id,
            outcome=outcome,
            request_id=request.state.request_id,
        )
    )


def origin_check(request: Request) -> None:
    if request.headers.get("origin") != settings(request).app_origin:
        raise HTTPException(403, "Untrusted request origin")


@dataclass
class Actor:
    user: User
    session: UserSession


def actor(request: Request, db: DB) -> Actor:
    raw = request.cookies.get(cookie_name(SESSION_COOKIE, request))
    if not raw or len(raw) != 43:
        raise HTTPException(401, "Authentication required")
    record = db.execute(
        select(User, UserSession)
        .join(UserSession, UserSession.user_id == User.id)
        .where(
            UserSession.token_hash == digest(raw),
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now(),
            User.active.is_(True),
        )
    ).one_or_none()
    if record is None:
        raise HTTPException(401, "Authentication required")
    user, session = record
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        submitted = request.headers.get("x-csrf-token", "")
        if (
            request.headers.get("origin") != settings(request).app_origin
            or len(submitted) != 43
            or not compare_digest(digest(submitted), session.csrf_hash)
        ):
            audit(db, request, "auth.csrf_denied", actor_id=user.id, outcome="denied")
            db.commit()
            raise HTTPException(403, "Invalid request origin or CSRF token")
    return Actor(user, session)


Human = Annotated[Actor, Depends(actor)]


def admin(request: Request, human: Human, db: DB) -> Actor:
    if human.user.role != "admin":
        audit(db, request, "authorization.denied", actor_id=human.user.id, outcome="denied")
        db.commit()
        raise HTTPException(403, "Administrator permission required")
    return human


Admin = Annotated[Actor, Depends(admin)]


def project_access(project_id: UUID, request: Request, db: Session, human: Actor) -> Project:
    project = db.get(Project, project_id)
    if project is None or (
        human.user.role != "admin" and db.get(ProjectMember, (project_id, human.user.id)) is None
    ):
        audit(
            db,
            request,
            "authorization.project_denied",
            actor_id=human.user.id,
            resource_type="project",
            resource_id=project_id,
            outcome="denied",
        )
        db.commit()
        raise HTTPException(404, "Project not found")
    return project


def integration_actor(request: Request, db: DB) -> IntegrationCredential:
    scheme, _, raw = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not raw.startswith("sfci_") or len(raw) != 48:
        raise HTTPException(401, "Integration authentication required")
    credential = db.scalar(
        select(IntegrationCredential)
        .join(Project, Project.id == IntegrationCredential.project_id)
        .where(
            IntegrationCredential.token_hash == digest(raw),
            IntegrationCredential.revoked_at.is_(None),
            IntegrationCredential.expires_at > now(),
            Project.status == "active",
        )
    )
    if credential is None:
        raise HTTPException(401, "Integration authentication required")
    return credential


Integration = Annotated[IntegrationCredential, Depends(integration_actor)]


def lock_project(project_id: UUID, db: Session) -> Project:
    """Serialize project-state and credential mutations with integration writes."""
    project = db.scalar(
        select(Project)
        .where(Project.id == project_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if project is None:
        raise HTTPException(404, "Project not found")
    return project


def require_integration_scope(
    credential: IntegrationCredential, project_id: UUID, scope: str, db: Session, request: Request
) -> None:
    if credential.project_id == project_id and scope in credential.scopes:
        project = lock_project(project_id, db)
        # Recheck authentication under the same project lock as revocation/archival.
        current = db.scalar(
            select(IntegrationCredential)
            .where(
                IntegrationCredential.id == credential.id,
                IntegrationCredential.project_id == project_id,
                IntegrationCredential.revoked_at.is_(None),
                IntegrationCredential.expires_at > now(),
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if current is None or project.status != "active":
            raise HTTPException(401, "Integration authentication required")
        if scope in current.scopes:
            return
    audit(
        db,
        request,
        "integration.authorization_denied",
        actor_id=credential.id,
        actor_kind="integration",
        resource_type="project",
        project_id=credential.project_id,
        outcome="denied",
    )
    db.commit()
    raise HTTPException(403, "Integration permission denied")
