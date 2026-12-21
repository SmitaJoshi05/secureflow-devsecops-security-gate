from datetime import timedelta
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request, Response
from sqlalchemy import select, update

from app.auth.access import DB, Admin, Human, Integration, audit, lock_project, project_access
from app.auth.security import digest, now, token
from app.models import IntegrationCredential, Project, ProjectMember, User
from app.schemas.identity import (
    CredentialCreate,
    CredentialOut,
    IssuedCredential,
    MemberAdd,
    ProjectCreate,
    ProjectOut,
    ProjectPatch,
    UserOut,
)

router = APIRouter(tags=["projects"])


@router.get("/projects", response_model=list[ProjectOut])
def projects(
    human: Human,
    db: DB,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    q: str | None = Query(None, max_length=160),
) -> list[Project]:
    query = select(Project)
    if human.user.role != "admin":
        query = query.join(ProjectMember).where(ProjectMember.user_id == human.user.id)
    if q:
        query = query.where(Project.name.icontains(q, autoescape=True))
    return list(
        db.scalars(query.order_by(Project.created_at, Project.id).limit(limit).offset(offset))
    )


@router.post("/projects", response_model=ProjectOut, status_code=201)
def create_project(payload: ProjectCreate, request: Request, human: Admin, db: DB) -> Project:
    project = Project(**payload.model_dump(mode="json"), owner_id=human.user.id)
    db.add(project)
    db.flush()
    db.add(ProjectMember(project_id=project.id, user_id=human.user.id))
    audit(
        db,
        request,
        "project.created",
        actor_id=human.user.id,
        resource_type="project",
        resource_id=project.id,
        project_id=project.id,
    )
    db.commit()
    return project


@router.get("/projects/{project_id}", response_model=ProjectOut)
def get_project(project_id: UUID, request: Request, human: Human, db: DB) -> Project:
    return project_access(project_id, request, db, human)


@router.patch("/projects/{project_id}", response_model=ProjectOut)
def patch_project(
    project_id: UUID, payload: ProjectPatch, request: Request, human: Admin, db: DB
) -> Project:
    project = lock_project(project_id, db)
    values = payload.model_dump(exclude_unset=True, mode="json")
    nullable = {"description", "repository_url", "analyst_id", "owner_id"}
    for key, value in values.items():
        if value is None and key not in nullable:
            raise HTTPException(422, "Required project metadata cannot be null")
        if key in {"owner_id", "analyst_id"} and value is not None:
            uid = UUID(value)
            user = db.get(User, uid)
            if (
                user is None
                or not user.active
                or db.get(ProjectMember, (project.id, uid)) is None
                or (key == "analyst_id" and user.role != "analyst")
            ):
                raise HTTPException(422, "Assigned user must be an eligible active project member")
            value = uid
        setattr(project, key, value)
    if values.get("status") == "archived":
        db.execute(
            update(IntegrationCredential)
            .where(
                IntegrationCredential.project_id == project_id,
                IntegrationCredential.revoked_at.is_(None),
            )
            .values(revoked_at=now())
        )
    audit(
        db,
        request,
        "project.updated",
        actor_id=human.user.id,
        resource_type="project",
        resource_id=project.id,
        project_id=project.id,
    )
    db.commit()
    return project


@router.get("/projects/{project_id}/members", response_model=list[UserOut])
def members(
    project_id: UUID,
    request: Request,
    human: Admin,
    db: DB,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> list[User]:
    project_access(project_id, request, db, human)
    return list(
        db.scalars(
            select(User)
            .join(ProjectMember)
            .where(ProjectMember.project_id == project_id)
            .order_by(User.id)
            .limit(limit)
            .offset(offset)
        )
    )


@router.post("/projects/{project_id}/members", status_code=204)
def add_member(
    project_id: UUID, payload: MemberAdd, request: Request, human: Admin, db: DB
) -> Response:
    lock_project(project_id, db)
    user = db.get(User, payload.user_id)
    if user is None or not user.active:
        raise HTTPException(404, "Active user not found")
    if db.get(ProjectMember, (project_id, user.id)) is not None:
        raise HTTPException(409, "User is already a member")
    db.add(ProjectMember(project_id=project_id, user_id=user.id))
    audit(
        db,
        request,
        "project.member_added",
        actor_id=human.user.id,
        resource_type="user",
        resource_id=user.id,
        project_id=project_id,
    )
    db.commit()
    return Response(status_code=204)


@router.delete("/projects/{project_id}/members/{user_id}", status_code=204)
def remove_member(
    project_id: UUID, user_id: UUID, request: Request, human: Admin, db: DB
) -> Response:
    project = lock_project(project_id, db)
    member = db.get(ProjectMember, (project_id, user_id))
    if member is None:
        raise HTTPException(404, "Membership not found")
    if user_id in (project.owner_id, project.analyst_id):
        raise HTTPException(409, "Reassign the project owner or analyst before removing membership")
    db.delete(member)
    audit(
        db,
        request,
        "project.member_removed",
        actor_id=human.user.id,
        resource_type="user",
        resource_id=user_id,
        project_id=project_id,
    )
    db.commit()
    return Response(status_code=204)


@router.get("/projects/{project_id}/credentials", response_model=list[CredentialOut])
def credentials(
    project_id: UUID,
    request: Request,
    human: Admin,
    db: DB,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> list[IntegrationCredential]:
    project_access(project_id, request, db, human)
    return list(
        db.scalars(
            select(IntegrationCredential)
            .where(IntegrationCredential.project_id == project_id)
            .order_by(IntegrationCredential.created_at, IntegrationCredential.id)
            .limit(limit)
            .offset(offset)
        )
    )


@router.post("/projects/{project_id}/credentials", response_model=IssuedCredential, status_code=201)
def issue_credential(
    project_id: UUID, payload: CredentialCreate, request: Request, human: Admin, db: DB
) -> IssuedCredential:
    project = lock_project(project_id, db)
    if project.status != "active":
        raise HTTPException(409, "Project is archived")
    raw = "sfci_" + token()
    credential = IntegrationCredential(
        project_id=project_id,
        created_by=human.user.id,
        name=payload.name,
        scopes=payload.scopes,
        token_hash=digest(raw),
        expires_at=now() + timedelta(days=payload.expires_in_days),
    )
    db.add(credential)
    db.flush()
    audit(
        db,
        request,
        "integration.issued",
        actor_id=human.user.id,
        resource_type="integration",
        resource_id=credential.id,
        project_id=project_id,
    )
    db.commit()
    return IssuedCredential(**CredentialOut.model_validate(credential).model_dump(), token=raw)


@router.delete("/projects/{project_id}/credentials/{credential_id}", status_code=204)
def revoke_credential(
    project_id: UUID, credential_id: UUID, request: Request, human: Admin, db: DB
) -> Response:
    lock_project(project_id, db)
    credential = db.scalar(
        select(IntegrationCredential).where(
            IntegrationCredential.id == credential_id,
            IntegrationCredential.project_id == project_id,
        )
    )
    if credential is None:
        raise HTTPException(404, "Credential not found")
    credential.revoked_at = now()
    audit(
        db,
        request,
        "integration.revoked",
        actor_id=human.user.id,
        resource_type="integration",
        resource_id=credential.id,
        project_id=project_id,
    )
    db.commit()
    return Response(status_code=204)


@router.get("/integrations/me", response_model=CredentialOut)
def integration_me(integration: Integration) -> IntegrationCredential:
    return integration
