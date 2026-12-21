from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from app.auth.access import DB, Admin, audit
from app.auth.security import hash_password, now
from app.models import Project, User, UserSession
from app.schemas.identity import UserCreate, UserOut, UserPatch

router = APIRouter(prefix="/users", tags=["users"])


@router.get("", response_model=list[UserOut])
def users(
    _: Admin, db: DB, limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0)
) -> list[User]:
    return list(
        db.scalars(select(User).order_by(User.created_at, User.id).limit(limit).offset(offset))
    )


@router.post("", response_model=UserOut, status_code=201)
def create_user(payload: UserCreate, request: Request, human: Admin, db: DB) -> User:
    user = User(
        email=payload.email,
        display_name=payload.display_name,
        role=payload.role,
        password_hash=hash_password(payload.password),
    )
    db.add(user)
    try:
        db.flush()
        audit(
            db,
            request,
            "user.created",
            actor_id=human.user.id,
            resource_type="user",
            resource_id=user.id,
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Account already exists") from None
    return user


@router.patch("/{user_id}", response_model=UserOut)
def update_user(user_id: UUID, payload: UserPatch, request: Request, human: Admin, db: DB) -> User:
    user = db.scalar(select(User).where(User.id == user_id).with_for_update())
    if user is None:
        raise HTTPException(404, "User not found")
    # Avoid disabling any administrator through this API; admin lifecycle is an operator task.
    if user.role == "admin" and (payload.active is False or payload.role not in (None, "admin")):
        raise HTTPException(409, "Administrator accounts require operator management")
    role_changed = payload.role is not None and payload.role != user.role
    status_changed = payload.active is not None and payload.active != user.active
    if payload.role is not None and role_changed:
        if (
            user.role == "analyst"
            and db.scalar(select(Project.id).where(Project.analyst_id == user.id).limit(1))
            is not None
        ):
            raise HTTPException(409, "Reassign projects before changing analyst role")
        user.role = payload.role
    if payload.active is not None:
        user.active = payload.active
    if (status_changed and payload.active is False) or role_changed:
        db.execute(
            update(UserSession)
            .where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
            .values(revoked_at=now())
        )
    for changed, action in (
        (status_changed, "user.status_changed"),
        (role_changed, "user.role_changed"),
    ):
        if changed:
            audit(
                db,
                request,
                action,
                actor_id=human.user.id,
                resource_type="user",
                resource_id=user.id,
            )
    db.commit()
    return user
