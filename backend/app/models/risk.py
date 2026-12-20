from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"
    __table_args__ = (
        UniqueConstraint("scan_id", "context_sha256", name="uq_risk_assessment_context"),
        CheckConstraint(
            "risk_score IS NULL OR risk_score BETWEEN 0 AND 100", name="ck_risk_assessment_score"
        ),
        CheckConstraint(
            "risk_level IN ('critical','high','medium','low','info','none','unknown')",
            name="ck_risk_assessment_level",
        ),
        CheckConstraint(
            "evidence_state IN ('collected','limited','partial')",
            name="ck_risk_assessment_evidence",
        ),
        Index("ix_risk_scan_created", "scan_id", "created_at", "id"),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    scan_id: Mapped[UUID] = mapped_column(ForeignKey("scan_runs.id"))
    model_version: Mapped[str] = mapped_column(String(64))
    context_sha256: Mapped[str] = mapped_column(String(64))
    criticality: Mapped[str] = mapped_column(String(20))
    exposure: Mapped[str] = mapped_column(String(20))
    environment: Mapped[str] = mapped_column(String(20))
    evidence_state: Mapped[str] = mapped_column(String(20))
    coverage: Mapped[dict[str, str]] = mapped_column(JSON)
    risk_score: Mapped[int | None] = mapped_column(Integer)
    risk_level: Mapped[str] = mapped_column(String(20))
    finding_count: Mapped[int] = mapped_column(Integer)
    estimated_count: Mapped[int] = mapped_column(Integer)
    severity_counts: Mapped[dict[str, int]] = mapped_column(JSON)
    risk_counts: Mapped[dict[str, int]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FindingRisk(Base):
    __tablename__ = "finding_risks"
    __table_args__ = (
        UniqueConstraint("assessment_id", "finding_id", name="uq_finding_risk_assessment"),
        CheckConstraint("score BETWEEN 0 AND 100", name="ck_finding_risk_score"),
        CheckConstraint(
            "level IN ('critical','high','medium','low','info')", name="ck_finding_risk_level"
        ),
        Index("ix_finding_risk_priority", "assessment_id", "score", "id"),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    assessment_id: Mapped[UUID] = mapped_column(ForeignKey("risk_assessments.id"))
    finding_id: Mapped[UUID] = mapped_column(ForeignKey("findings.id"))
    score: Mapped[int] = mapped_column(Integer)
    level: Mapped[str] = mapped_column(String(20))
    estimated: Mapped[bool] = mapped_column(Boolean)
    rationale: Mapped[dict[str, Any]] = mapped_column(JSON)
