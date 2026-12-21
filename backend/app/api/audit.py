from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request
from sqlalchemy import select

from app.auth.access import DB, Human, audit, project_access
from app.models import AuditEvent
from app.schemas.identity import AuditOut

router = APIRouter(tags=["audit"])


@router.get("/audit-events", response_model=list[AuditOut])
def get_audit(
    request: Request,
    human: Human,
    db: DB,
    project_id: UUID | None = None,
    action: str | None = Query(None, max_length=80),
    outcome: str | None = Query(None, max_length=20),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> list[AuditEvent]:
    if human.user.role not in {"admin", "auditor"}:
        audit(db, request, "authorization.denied", actor_id=human.user.id, outcome="denied")
        db.commit()
        raise HTTPException(403, "Audit permission required")
    if human.user.role != "admin" and project_id is None:
        raise HTTPException(403, "Project scope required")
    query = select(AuditEvent)
    if project_id is not None:
        project_access(project_id, request, db, human)
        query = query.where(AuditEvent.project_id == project_id)
    if action:
        query = query.where(AuditEvent.action == action)
    if outcome:
        query = query.where(AuditEvent.outcome == outcome)
    return list(
        db.scalars(
            query.order_by(AuditEvent.created_at.desc(), AuditEvent.id).limit(limit).offset(offset)
        )
    )
