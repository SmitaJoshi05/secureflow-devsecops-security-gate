from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import JSON, CheckConstraint, DateTime, ForeignKey, String, Text, Uuid, func
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class Project(Base):
    """Registered software project; authorization is enforced through membership."""

    __tablename__ = "projects"
    __table_args__ = (
        CheckConstraint(
            "criticality IN ('low','medium','high','critical')", name="ck_project_criticality"
        ),
        CheckConstraint(
            "exposure IN ('internal','internet-facing','other')", name="ck_project_exposure"
        ),
        CheckConstraint("status IN ('active','archived')", name="ck_project_status"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    repository_url: Mapped[str | None] = mapped_column(String(2048))
    default_branch: Mapped[str] = mapped_column(String(255), default="main", server_default="main")
    criticality: Mapped[str] = mapped_column(String(20), default="medium", server_default="medium")
    exposure: Mapped[str] = mapped_column(String(20), default="internal", server_default="internal")
    status: Mapped[str] = mapped_column(String(20), default="active", server_default="active")
    environments: Mapped[list[str]] = mapped_column(
        JSON, default=lambda: ["development"], server_default='["development"]'
    )
    owner_id: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", name="fk_project_owner"))
    analyst_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("users.id", name="fk_project_analyst")
    )
